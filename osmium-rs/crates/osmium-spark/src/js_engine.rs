//! Executable stack-based Bytecode VM, recursive-descent JS-to-bytecode compiler,
//! and pluggable optimizing ES2024+ JIT backend trait.

use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, PartialEq)]
pub enum JsValue {
    Undefined,
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsValue>),
    Object(BTreeMap<String, JsValue>),
    Function(usize),
}

impl JsValue {
    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Undefined | Self::Null => false,
            Self::Bool(b) => *b,
            Self::Number(n) => *n != 0.0 && !n.is_nan(),
            Self::String(s) => !s.is_empty(),
            Self::Array(_) | Self::Object(_) | Self::Function(_) => true,
        }
    }

    pub fn as_number(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            Self::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Self::Null => Some(0.0),
            Self::String(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        }
    }

    pub fn to_js_string(&self) -> String {
        match self {
            Self::Undefined => "undefined".to_string(),
            Self::Null => "null".to_string(),
            Self::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Self::Number(n) => {
                if n.is_nan() {
                    "NaN".to_string()
                } else if n.is_infinite() {
                    if *n > 0.0 { "Infinity".to_string() } else { "-Infinity".to_string() }
                } else if *n == 0.0 {
                    "0".to_string()
                } else if n.fract() == 0.0 && n.abs() < 1e15 {
                    format!("{}", *n as i64)
                } else {
                    format!("{}", n)
                }
            }
            Self::String(s) => s.clone(),
            Self::Array(items) => {
                items.iter().map(|v| v.to_js_string()).collect::<Vec<_>>().join(",")
            }
            Self::Object(_) => "[object Object]".to_string(),
            Self::Function(ip) => format!("function() {{ [bytecode @{}] }}", ip),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsCompileTier {
    Interpreter,
    BytecodeVm,
    BaselineJit,
    OptimizingJit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsError {
    StackUnderflow,
    InvalidOpcode,
    DivisionByZero,
    CallDepthExceeded,
    Runtime(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum OpCode {
    PushConst(usize),
    LoadLocal(usize),
    StoreLocal(usize),
    Dup,
    Pop,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    Neg,
    Not,
    TypeOf,
    Equal,
    StrictEqual,
    LessThan,
    LessOrEqual,
    GreaterThan,
    GreaterOrEqual,
    BitAnd,
    BitOr,
    BitXor,
    MakeArray(usize),
    MakeObject(usize),
    GetIndex,
    SetIndex,
    GetProp(String),
    SetProp(String),
    ArrayPush,
    ArraySpread,
    MethodCall(String, usize),
    CallBuiltin(String, usize),
    Jump(usize),
    JumpIfFalse(usize),
    JumpIfNotNullish(usize),
    PushFn(usize),
    Call(usize, usize),
    CallValue(usize, usize),
    Ret,
    Return,
}

#[derive(Clone, Debug, Default)]
pub struct BytecodeChunk {
    pub constants: Vec<JsValue>,
    pub code: Vec<OpCode>,
}

impl BytecodeChunk {
    pub fn add_const(&mut self, value: JsValue) -> usize {
        if let Some(existing) = self.constants.iter().position(|c| match (c, &value) {
            (JsValue::Number(a), JsValue::Number(b)) => a.to_bits() == b.to_bits(),
            _ => c == &value,
        }) {
            return existing;
        }
        let idx = self.constants.len();
        self.constants.push(value);
        idx
    }

    pub fn emit(&mut self, op: OpCode) {
        self.code.push(op);
    }

    /// Jump-safe peephole constant-folding pass: folds adjacent `PushConst(a), PushConst(b), BinOp`
    /// sequences when none of the three instructions is a branch/call target, remapping all jump
    /// and call targets afterward. Returns the number of folded instructions removed.
    pub fn optimize(&mut self) -> usize {
        let len = self.code.len();
        if len < 3 {
            return 0;
        }
        let mut protected = vec![false; len + 1];
        for op in &self.code {
            match *op {
                OpCode::Jump(t)
                | OpCode::JumpIfFalse(t)
                | OpCode::JumpIfNotNullish(t)
                | OpCode::PushFn(t)
                | OpCode::Call(t, _) => {
                    if t < protected.len() {
                        protected[t] = true;
                    }
                }
                _ => {}
            }
        }
        let mut new_code: Vec<OpCode> = Vec::with_capacity(len);
        let mut index_map = vec![0usize; len + 1];
        let mut i = 0usize;
        while i < len {
            index_map[i] = new_code.len();
            if i + 1 < len && !protected[i + 1] {
                match (&self.code[i], &self.code[i + 1]) {
                    (OpCode::PushConst(ca), OpCode::Not) => {
                        if let Some(val) = self.constants.get(*ca).cloned() {
                            let truthy = match val {
                                JsValue::Undefined | JsValue::Null => false,
                                JsValue::Bool(b) => b,
                                JsValue::Number(n) => n != 0.0 && !n.is_nan(),
                                JsValue::String(s) => !s.is_empty(),
                                JsValue::Array(_) | JsValue::Object(_) | JsValue::Function(_) => true,
                            };
                            let cidx = self.add_const(JsValue::Bool(!truthy));
                            new_code.push(OpCode::PushConst(cidx));
                            index_map[i + 1] = index_map[i];
                            i += 2;
                            continue;
                        }
                    }
                    (OpCode::PushConst(ca), OpCode::Neg) => {
                        if let Some(val) = self.constants.get(*ca) {
                            let num = val.as_number().unwrap_or(f64::NAN);
                            let cidx = self.add_const(JsValue::Number(-num));
                            new_code.push(OpCode::PushConst(cidx));
                            index_map[i + 1] = index_map[i];
                            i += 2;
                            continue;
                        }
                    }
                    _ => {}
                }
            }
            if i + 2 < len && !protected[i + 1] && !protected[i + 2] {
                if let (OpCode::PushConst(ca), OpCode::PushConst(cb)) = (&self.code[i], &self.code[i + 1]) {
                    if let (Some(va), Some(vb)) = (self.constants.get(*ca).cloned(), self.constants.get(*cb).cloned()) {
                        let folded = match (&va, &vb, &self.code[i + 2]) {
                            (JsValue::Number(a), JsValue::Number(b), OpCode::Add) => Some(JsValue::Number(a + b)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::Sub) => Some(JsValue::Number(a - b)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::Mul) => Some(JsValue::Number(a * b)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::Div) if *b != 0.0 => Some(JsValue::Number(a / b)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::Mod) if *b != 0.0 => Some(JsValue::Number(a % b)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::Pow) => Some(JsValue::Number(a.powf(*b))),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::BitAnd) => Some(JsValue::Number(((*a as i32) & (*b as i32)) as f64)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::BitOr) => Some(JsValue::Number(((*a as i32) | (*b as i32)) as f64)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::BitXor) => Some(JsValue::Number(((*a as i32) ^ (*b as i32)) as f64)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::LessThan) => Some(JsValue::Bool(a < b)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::LessOrEqual) => Some(JsValue::Bool(a <= b)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::GreaterThan) => Some(JsValue::Bool(a > b)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::GreaterOrEqual) => Some(JsValue::Bool(a >= b)),
                            (JsValue::Number(a), JsValue::Number(b), OpCode::Equal | OpCode::StrictEqual) => Some(JsValue::Bool(a == b)),
                            (JsValue::String(a), JsValue::String(b), OpCode::Add) => Some(JsValue::String(format!("{}{}", a, b))),
                            _ => None,
                        };
                        if let Some(val) = folded {
                            let cidx = self.add_const(val);
                            new_code.push(OpCode::PushConst(cidx));
                            index_map[i + 1] = index_map[i];
                            index_map[i + 2] = index_map[i];
                            i += 3;
                            continue;
                        }
                    }
                }
            }
            new_code.push(self.code[i].clone());
            i += 1;
        }
        index_map[len] = new_code.len();
        for op in &mut new_code {
            match op {
                OpCode::Jump(t)
                | OpCode::JumpIfFalse(t)
                | OpCode::JumpIfNotNullish(t)
                | OpCode::PushFn(t)
                | OpCode::Call(t, _) => {
                    if let Some(&mapped) = index_map.get(*t) {
                        *t = mapped;
                    }
                }
                _ => {}
            }
        }
        let saved = self.code.len().saturating_sub(new_code.len());
        self.code = new_code;
        saved
    }

    /// Run multi-pass constant folding (up to 4 passes), collapse no-op jumps, prune unreferenced constants, and shrink backing vectors.
    pub fn optimize_full(&mut self) -> usize {
        let mut total_saved = 0usize;
        for _ in 0..4 {
            let saved = self.optimize();
            if saved == 0 {
                break;
            }
            total_saved += saved;
        }
        total_saved += self.eliminate_dead_jumps();
        total_saved += self.eliminate_redundant_push_pop();
        total_saved += self.eliminate_unreachable_tail();
        self.compact();
        total_saved
    }

    /// Remove dead `PushConst(_)` followed immediately by `Pop` when neither instruction is a branch target (Spark v2.2).
    pub fn eliminate_redundant_push_pop(&mut self) -> usize {
        let len = self.code.len();
        if len < 2 {
            return 0;
        }
        let mut is_target = vec![false; len + 1];
        for op in &self.code {
            match *op {
                OpCode::Jump(t)
                | OpCode::JumpIfFalse(t)
                | OpCode::JumpIfNotNullish(t)
                | OpCode::PushFn(t)
                | OpCode::Call(t, _) => {
                    is_target[t.min(len)] = true;
                }
                _ => {}
            }
        }
        let mut keep = vec![true; len];
        let mut i = 0;
        while i + 1 < len {
            if matches!(self.code[i], OpCode::PushConst(_))
                && matches!(self.code[i + 1], OpCode::Pop)
                && !is_target[i + 1]
            {
                keep[i] = false;
                keep[i + 1] = false;
                i += 2;
                continue;
            }
            i += 1;
        }
        let mut remap = vec![0usize; len + 1];
        let mut new_ip = 0usize;
        for idx in 0..len {
            remap[idx] = new_ip;
            if keep[idx] {
                new_ip += 1;
            }
        }
        remap[len] = new_ip;
        let saved = len.saturating_sub(new_ip);
        if saved == 0 {
            return 0;
        }
        let mut next_code = Vec::with_capacity(new_ip);
        for (idx, op) in self.code.drain(..).enumerate() {
            if !keep[idx] {
                continue;
            }
            let patched = match op {
                OpCode::Jump(t) => OpCode::Jump(remap[t.min(len)]),
                OpCode::JumpIfFalse(t) => OpCode::JumpIfFalse(remap[t.min(len)]),
                OpCode::JumpIfNotNullish(t) => OpCode::JumpIfNotNullish(remap[t.min(len)]),
                OpCode::PushFn(t) => OpCode::PushFn(remap[t.min(len)]),
                OpCode::Call(t, argc) => OpCode::Call(remap[t.min(len)], argc),
                other => other,
            };
            next_code.push(patched);
        }
        self.code = next_code;
        saved
    }

    /// Strip dead opcodes immediately following unconditional `Return`/`Ret`/`Jump` up to the next branch target (Spark v2.3).
    pub fn eliminate_unreachable_tail(&mut self) -> usize {
        let len = self.code.len();
        if len < 2 {
            return 0;
        }
        let mut is_target = vec![false; len + 1];
        for op in &self.code {
            match *op {
                OpCode::Jump(t)
                | OpCode::JumpIfFalse(t)
                | OpCode::JumpIfNotNullish(t)
                | OpCode::PushFn(t)
                | OpCode::Call(t, _) => {
                    is_target[t.min(len)] = true;
                }
                _ => {}
            }
        }
        let mut keep = vec![true; len];
        let mut dead = false;
        for (i, op) in self.code.iter().enumerate() {
            if is_target[i] {
                dead = false;
            }
            if dead {
                keep[i] = false;
            } else if matches!(op, OpCode::Return | OpCode::Ret | OpCode::Jump(_)) {
                dead = true;
            }
        }
        let mut remap = vec![0usize; len + 1];
        let mut new_ip = 0usize;
        for idx in 0..len {
            remap[idx] = new_ip;
            if keep[idx] {
                new_ip += 1;
            }
        }
        remap[len] = new_ip;
        let saved = len.saturating_sub(new_ip);
        if saved == 0 {
            return 0;
        }
        let mut next_code = Vec::with_capacity(new_ip);
        for (idx, op) in self.code.drain(..).enumerate() {
            if !keep[idx] {
                continue;
            }
            let patched = match op {
                OpCode::Jump(t) => OpCode::Jump(remap[t.min(len)]),
                OpCode::JumpIfFalse(t) => OpCode::JumpIfFalse(remap[t.min(len)]),
                OpCode::JumpIfNotNullish(t) => OpCode::JumpIfNotNullish(remap[t.min(len)]),
                OpCode::PushFn(t) => OpCode::PushFn(remap[t.min(len)]),
                OpCode::Call(t, argc) => OpCode::Call(remap[t.min(len)], argc),
                other => other,
            };
            next_code.push(patched);
        }
        self.code = next_code;
        saved
    }

    /// Collapse unconditional jumps pointing directly to the next instruction and remap branch targets.
    pub fn eliminate_dead_jumps(&mut self) -> usize {
        let len = self.code.len();
        if len == 0 {
            return 0;
        }
        let mut keep = vec![true; len];
        for (i, op) in self.code.iter().enumerate() {
            if let OpCode::Jump(target) = op {
                if *target == i + 1 {
                    keep[i] = false;
                }
            }
        }
        let mut remap = vec![0usize; len + 1];
        let mut new_ip = 0usize;
        for i in 0..len {
            remap[i] = new_ip;
            if keep[i] {
                new_ip += 1;
            }
        }
        remap[len] = new_ip;
        let saved = len.saturating_sub(new_ip);
        if saved == 0 {
            return 0;
        }
        let mut next_code = Vec::with_capacity(new_ip);
        for (i, op) in self.code.drain(..).enumerate() {
            if !keep[i] {
                continue;
            }
            let patched = match op {
                OpCode::Jump(t) => OpCode::Jump(remap[t.min(len)]),
                OpCode::JumpIfFalse(t) => OpCode::JumpIfFalse(remap[t.min(len)]),
                OpCode::JumpIfNotNullish(t) => OpCode::JumpIfNotNullish(remap[t.min(len)]),
                OpCode::PushFn(t) => OpCode::PushFn(remap[t.min(len)]),
                OpCode::Call(t, argc) => OpCode::Call(remap[t.min(len)], argc),
                other => other,
            };
            next_code.push(patched);
        }
        self.code = next_code;
        saved
    }

    /// Drop unreferenced constants created during folding and release excess heap capacity.
    pub fn compact(&mut self) {
        if !self.constants.is_empty() {
            let mut remap: Vec<Option<usize>> = vec![None; self.constants.len()];
            let mut new_consts: Vec<JsValue> = Vec::with_capacity(self.constants.len());
            for op in &mut self.code {
                if let OpCode::PushConst(idx) = op {
                    if let Some(&mapped) = remap.get(*idx).and_then(|o| o.as_ref()) {
                        *idx = mapped;
                    } else if let Some(val) = self.constants.get(*idx) {
                        let new_idx = new_consts.len();
                        new_consts.push(val.clone());
                        remap[*idx] = Some(new_idx);
                        *idx = new_idx;
                    }
                }
            }
            self.constants = new_consts;
        }
        self.constants.shrink_to_fit();
        self.code.shrink_to_fit();
    }
}

#[derive(Clone, Debug)]
struct CallFrame {
    return_ip: usize,
    saved_locals: Vec<JsValue>,
}

/// Deterministic stack-based bytecode VM executing compiled expressions, arrays & call frames.
#[derive(Clone, Debug, Default)]
pub struct BytecodeVm {
    pub stack: Vec<JsValue>,
    pub locals: Vec<JsValue>,
    frames: Vec<CallFrame>,
}

impl BytecodeVm {
    /// Default per-invocation instruction budget preventing runaway/infinite bytecode loops.
    pub const DEFAULT_MAX_STEPS: usize = 100_000;
    pub const MAX_CALL_DEPTH: usize = 64;

    pub fn new(local_slots: usize) -> Self {
        Self {
            stack: Vec::with_capacity(32),
            locals: vec![JsValue::Undefined; local_slots],
            frames: Vec::with_capacity(8),
        }
    }

    pub fn execute(&mut self, chunk: &BytecodeChunk) -> Result<JsValue, JsError> {
        self.execute_with_limit(chunk, Self::DEFAULT_MAX_STEPS)
    }

    pub fn execute_with_limit(
        &mut self,
        chunk: &BytecodeChunk,
        max_steps: usize,
    ) -> Result<JsValue, JsError> {
        self.frames.clear();
        let mut remaining = max_steps;
        self.run_frame(chunk, 0, &mut remaining)
    }

    fn invoke_fn(
        &mut self,
        chunk: &BytecodeChunk,
        fn_val: &JsValue,
        args: Vec<JsValue>,
        remaining_steps: &mut usize,
    ) -> Result<JsValue, JsError> {
        let JsValue::Function(target) = fn_val else {
            return Err(JsError::Runtime("Expected function callback".into()));
        };
        if *target >= chunk.code.len() {
            return Err(JsError::InvalidOpcode);
        }
        if self.frames.len() >= Self::MAX_CALL_DEPTH {
            return Err(JsError::CallDepthExceeded);
        }
        let saved_locals = std::mem::replace(&mut self.locals, args);
        self.frames.push(CallFrame { return_ip: usize::MAX, saved_locals });
        self.run_frame(chunk, *target, remaining_steps)
    }

    fn run_frame(
        &mut self,
        chunk: &BytecodeChunk,
        mut ip: usize,
        remaining_steps: &mut usize,
    ) -> Result<JsValue, JsError> {
        while ip < chunk.code.len() {
            if *remaining_steps == 0 {
                return Err(JsError::Runtime("instruction step limit exceeded".into()));
            }
            *remaining_steps -= 1;
            let op = &chunk.code[ip];
            ip += 1;
            match op {
                OpCode::PushConst(idx) => {
                    let val = chunk.constants.get(*idx).cloned().ok_or(JsError::InvalidOpcode)?;
                    self.stack.push(val);
                }
                OpCode::LoadLocal(slot) => {
                    let val = self.locals.get(*slot).cloned().unwrap_or(JsValue::Undefined);
                    self.stack.push(val);
                }
                OpCode::StoreLocal(slot) => {
                    let val = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    if *slot >= self.locals.len() {
                        self.locals.resize(*slot + 1, JsValue::Undefined);
                    }
                    self.locals[*slot] = val;
                }
                OpCode::Dup => {
                    let top = self.stack.last().cloned().ok_or(JsError::StackUnderflow)?;
                    self.stack.push(top);
                }
                OpCode::Pop => {
                    self.stack.pop().ok_or(JsError::StackUnderflow)?;
                }
                OpCode::Add => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let res = match (&a, &b) {
                        (JsValue::String(_), _) | (_, JsValue::String(_)) => {
                            JsValue::String(format!("{}{}", a.to_js_string(), b.to_js_string()))
                        }
                        _ => JsValue::Number(a.as_number().unwrap_or(f64::NAN) + b.as_number().unwrap_or(f64::NAN)),
                    };
                    self.stack.push(res);
                }
                OpCode::Sub => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    self.stack.push(JsValue::Number(a - b));
                }
                OpCode::Mul => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    self.stack.push(JsValue::Number(a * b));
                }
                OpCode::Div => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    if b == 0.0 {
                        return Err(JsError::DivisionByZero);
                    }
                    self.stack.push(JsValue::Number(a / b));
                }
                OpCode::Mod => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    if b == 0.0 {
                        return Err(JsError::DivisionByZero);
                    }
                    self.stack.push(JsValue::Number(a % b));
                }
                OpCode::Pow => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    self.stack.push(JsValue::Number(a.powf(b)));
                }
                OpCode::Neg => {
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    self.stack.push(JsValue::Number(-a));
                }
                OpCode::Not => {
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    self.stack.push(JsValue::Bool(!a.is_truthy()));
                }
                OpCode::TypeOf => {
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let ty = match a {
                        JsValue::Undefined => "undefined",
                        JsValue::Bool(_) => "boolean",
                        JsValue::Number(_) => "number",
                        JsValue::String(_) => "string",
                        JsValue::Function(_) => "function",
                        JsValue::Null | JsValue::Array(_) | JsValue::Object(_) => "object",
                    };
                    self.stack.push(JsValue::String(ty.to_string()));
                }
                OpCode::Equal => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let eq = match (&a, &b) {
                        (JsValue::Undefined, JsValue::Null) | (JsValue::Null, JsValue::Undefined) => true,
                        (JsValue::Number(x), JsValue::String(s)) | (JsValue::String(s), JsValue::Number(x)) => {
                            s.trim().parse::<f64>().map_or(false, |n| n == *x)
                        }
                        _ => a == b,
                    };
                    self.stack.push(JsValue::Bool(eq));
                }
                OpCode::StrictEqual => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    self.stack.push(JsValue::Bool(a == b));
                }
                OpCode::LessThan => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    self.stack.push(JsValue::Bool(a < b));
                }
                OpCode::LessOrEqual => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    self.stack.push(JsValue::Bool(a <= b));
                }
                OpCode::GreaterThan => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    self.stack.push(JsValue::Bool(a > b));
                }
                OpCode::GreaterOrEqual => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(f64::NAN);
                    self.stack.push(JsValue::Bool(a >= b));
                }
                OpCode::BitAnd => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(0.0) as i32;
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(0.0) as i32;
                    self.stack.push(JsValue::Number((a & b) as f64));
                }
                OpCode::BitOr => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(0.0) as i32;
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(0.0) as i32;
                    self.stack.push(JsValue::Number((a | b) as f64));
                }
                OpCode::BitXor => {
                    let b = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(0.0) as i32;
                    let a = self.stack.pop().ok_or(JsError::StackUnderflow)?.as_number().unwrap_or(0.0) as i32;
                    self.stack.push(JsValue::Number((a ^ b) as f64));
                }
                OpCode::MakeArray(count) => {
                    if self.stack.len() < *count {
                        return Err(JsError::StackUnderflow);
                    }
                    let split_at = self.stack.len() - *count;
                    let items = self.stack.split_off(split_at);
                    self.stack.push(JsValue::Array(items));
                }
                OpCode::MakeObject(pair_count) => {
                    let needed = pair_count.saturating_mul(2);
                    if self.stack.len() < needed {
                        return Err(JsError::StackUnderflow);
                    }
                    let split_at = self.stack.len() - needed;
                    let flat = self.stack.split_off(split_at);
                    let mut map = BTreeMap::new();
                    for pair in flat.chunks_exact(2) {
                        map.insert(pair[0].to_js_string(), pair[1].clone());
                    }
                    self.stack.push(JsValue::Object(map));
                }
                OpCode::GetIndex => {
                    let idx_val = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let arr_val = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let res = match (arr_val, idx_val) {
                        (JsValue::Array(items), iv) => match iv.as_number() {
                            Some(n) if n >= 0.0 => items.get(n as usize).cloned().unwrap_or(JsValue::Undefined),
                            _ => JsValue::Undefined,
                        },
                        (JsValue::Object(map), kv) => {
                            map.get(&kv.to_js_string()).cloned().unwrap_or(JsValue::Undefined)
                        }
                        (JsValue::String(s), iv) => match iv.as_number() {
                            Some(n) if n >= 0.0 => s
                                .chars()
                                .nth(n as usize)
                                .map(|c| JsValue::String(c.to_string()))
                                .unwrap_or(JsValue::Undefined),
                            _ => JsValue::Undefined,
                        },
                        _ => JsValue::Undefined,
                    };
                    self.stack.push(res);
                }
                OpCode::SetIndex => {
                    let val = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let idx_val = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let mut arr_val = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    match &mut arr_val {
                        JsValue::Array(items) => {
                            if let Some(n) = idx_val.as_number() {
                                if n >= 0.0 {
                                    let idx = (n as usize).min(4096);
                                    if idx >= items.len() {
                                        items.resize(idx + 1, JsValue::Undefined);
                                    }
                                    items[idx] = val;
                                }
                            }
                        }
                        JsValue::Object(map) => {
                            map.insert(idx_val.to_js_string(), val);
                        }
                        _ => {}
                    }
                    self.stack.push(arr_val);
                }
                OpCode::GetProp(key) => {
                    let target = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let res = match target {
                        JsValue::Object(map) => map.get(key).cloned().unwrap_or(JsValue::Undefined),
                        JsValue::Array(items) if key == "length" => JsValue::Number(items.len() as f64),
                        JsValue::String(s) if key == "length" => JsValue::Number(s.chars().count() as f64),
                        _ => JsValue::Undefined,
                    };
                    self.stack.push(res);
                }
                OpCode::SetProp(key) => {
                    let val = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let mut target = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    if let JsValue::Object(ref mut map) = target {
                        map.insert(key.clone(), val);
                    }
                    self.stack.push(target);
                }
                OpCode::ArrayPush => {
                    let val = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let mut target = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    if let JsValue::Array(ref mut items) = target {
                        items.push(val);
                    }
                    self.stack.push(target);
                }
                OpCode::ArraySpread => {
                    let spread_val = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let mut target = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    if let JsValue::Array(ref mut items) = target {
                        match spread_val {
                            JsValue::Array(extra) => items.extend(extra),
                            JsValue::String(s) => items.extend(s.chars().map(|c| JsValue::String(c.to_string()))),
                            other => items.push(other),
                        }
                    }
                    self.stack.push(target);
                }
                OpCode::MethodCall(method, arg_count) => {
                    if self.stack.len() < arg_count.saturating_add(1) {
                        return Err(JsError::StackUnderflow);
                    }
                    let split_at = self.stack.len() - *arg_count;
                    let args = self.stack.split_off(split_at);
                    let target = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    let res = match (target, method.as_str()) {
                        (JsValue::Array(items), "join") => {
                            let sep = args.first().map(|v| v.to_js_string()).unwrap_or_else(|| ",".to_string());
                            let joined = items.iter().map(|v| v.to_js_string()).collect::<Vec<_>>().join(&sep);
                            JsValue::String(joined)
                        }
                        (JsValue::Array(items), "includes") => {
                            let needle = args.first();
                            JsValue::Bool(needle.map_or(false, |n| items.iter().any(|it| it == n)))
                        }
                        (JsValue::Array(items), "indexOf") => {
                            let pos = args
                                .first()
                                .and_then(|n| items.iter().position(|it| it == n))
                                .map(|i| i as f64)
                                .unwrap_or(-1.0);
                            JsValue::Number(pos)
                        }
                        (JsValue::Array(mut items), "reverse") => {
                            items.reverse();
                            JsValue::Array(items)
                        }
                        (JsValue::Array(items), "slice") => {
                            let len = items.len() as isize;
                            let norm = |raw: f64| -> usize {
                                let i = raw as isize;
                                if i < 0 { (len + i).max(0) as usize } else { (i as usize).min(items.len()) }
                            };
                            let start = args.first().and_then(|v| v.as_number()).map(norm).unwrap_or(0);
                            let end = args.get(1).and_then(|v| v.as_number()).map(norm).unwrap_or(items.len());
                            if end <= start {
                                JsValue::Array(Vec::new())
                            } else {
                                JsValue::Array(items[start..end].to_vec())
                            }
                        }
                        (JsValue::Array(items), "at") => {
                            let len = items.len() as isize;
                            let idx = args.first().and_then(|v| v.as_number()).unwrap_or(0.0).trunc() as isize;
                            let resolved = if idx < 0 { len + idx } else { idx };
                            if resolved < 0 || resolved >= len {
                                JsValue::Undefined
                            } else {
                                items[resolved as usize].clone()
                            }
                        }
                        (JsValue::Array(items), "flat") => {
                            let mut out = Vec::new();
                            for item in items {
                                if let JsValue::Array(inner) = item {
                                    out.extend(inner);
                                } else {
                                    out.push(item);
                                }
                            }
                            JsValue::Array(out)
                        }
                        (JsValue::Array(mut items), "toReversed") => {
                            items.reverse();
                            JsValue::Array(items)
                        }
                        (JsValue::Array(mut items), "toSorted") => {
                            items.sort_by(|a, b| a.to_js_string().cmp(&b.to_js_string()));
                            JsValue::Array(items)
                        }
                        (JsValue::Array(mut items), "with") => {
                            let len = items.len() as isize;
                            let idx = args.first().and_then(|v| v.as_number()).unwrap_or(0.0).trunc() as isize;
                            let resolved = if idx < 0 { len + idx } else { idx };
                            if resolved >= 0 && (resolved as usize) < items.len() {
                                items[resolved as usize] = args.get(1).cloned().unwrap_or(JsValue::Undefined);
                            }
                            JsValue::Array(items)
                        }
                        (JsValue::Array(items), "lastIndexOf") => {
                            let pos = args
                                .first()
                                .and_then(|n| items.iter().rposition(|it| it == n))
                                .map(|i| i as f64)
                                .unwrap_or(-1.0);
                            JsValue::Number(pos)
                        }
                        (JsValue::Array(mut items), "fill") => {
                            let val = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let len = items.len() as isize;
                            let norm = |raw: f64| -> usize {
                                let i = raw as isize;
                                if i < 0 { (len + i).max(0) as usize } else { (i as usize).min(items.len()) }
                            };
                            let start = args.get(1).and_then(|v| v.as_number()).map(norm).unwrap_or(0);
                            let end = args.get(2).and_then(|v| v.as_number()).map(norm).unwrap_or(items.len());
                            for idx in start..end {
                                items[idx] = val.clone();
                            }
                            JsValue::Array(items)
                        }
                        (JsValue::Array(items), "map") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let mut out = Vec::with_capacity(items.len());
                            for (idx, item) in items.into_iter().enumerate() {
                                let mapped = self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![item, JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?;
                                out.push(mapped);
                            }
                            JsValue::Array(out)
                        }
                        (JsValue::Array(items), "flatMap") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let mut out = Vec::new();
                            for (idx, item) in items.into_iter().enumerate() {
                                let mapped = self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![item, JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?;
                                if let JsValue::Array(inner) = mapped {
                                    out.extend(inner);
                                } else {
                                    out.push(mapped);
                                }
                            }
                            JsValue::Array(out)
                        }
                        (JsValue::Array(items), "filter") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let mut out = Vec::new();
                            for (idx, item) in items.into_iter().enumerate() {
                                let keep = self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![item.clone(), JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?;
                                if keep.is_truthy() {
                                    out.push(item);
                                }
                            }
                            JsValue::Array(out)
                        }
                        (JsValue::Array(items), "reduce") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let (mut acc, start_idx) = if args.len() >= 2 {
                                (args[1].clone(), 0usize)
                            } else if !items.is_empty() {
                                (items[0].clone(), 1usize)
                            } else {
                                return Err(JsError::Runtime("Reduce of empty array with no initial value".into()));
                            };
                            for (idx, item) in items.into_iter().enumerate().skip(start_idx) {
                                acc = self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![acc, item, JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?;
                            }
                            acc
                        }
                        (JsValue::Array(items), "some") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let mut found = false;
                            for (idx, item) in items.into_iter().enumerate() {
                                if self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![item, JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?.is_truthy() {
                                    found = true;
                                    break;
                                }
                            }
                            JsValue::Bool(found)
                        }
                        (JsValue::Array(items), "every") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let mut all = true;
                            for (idx, item) in items.into_iter().enumerate() {
                                if !self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![item, JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?.is_truthy() {
                                    all = false;
                                    break;
                                }
                            }
                            JsValue::Bool(all)
                        }
                        (JsValue::Array(items), "find") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let mut found = JsValue::Undefined;
                            for (idx, item) in items.into_iter().enumerate() {
                                if self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![item.clone(), JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?.is_truthy() {
                                    found = item;
                                    break;
                                }
                            }
                            found
                        }
                        (JsValue::Array(items), "findIndex") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let mut found_idx = -1.0;
                            for (idx, item) in items.into_iter().enumerate() {
                                if self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![item, JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?.is_truthy() {
                                    found_idx = idx as f64;
                                    break;
                                }
                            }
                            JsValue::Number(found_idx)
                        }
                        (JsValue::Array(items), "forEach") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            for (idx, item) in items.into_iter().enumerate() {
                                self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![item, JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?;
                            }
                            JsValue::Undefined
                        }
                        (JsValue::Array(items), "findLast") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let mut found = JsValue::Undefined;
                            for (idx, item) in items.into_iter().enumerate().rev() {
                                if self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![item.clone(), JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?.is_truthy() {
                                    found = item;
                                    break;
                                }
                            }
                            found
                        }
                        (JsValue::Array(items), "findLastIndex") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let mut found_idx = -1.0;
                            for (idx, item) in items.into_iter().enumerate().rev() {
                                if self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![item, JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?.is_truthy() {
                                    found_idx = idx as f64;
                                    break;
                                }
                            }
                            JsValue::Number(found_idx)
                        }
                        (JsValue::Array(items), "reduceRight") => {
                            let cb = args.first().cloned().unwrap_or(JsValue::Undefined);
                            let arr_val = JsValue::Array(items.clone());
                            let mut iter = items.into_iter().enumerate().rev();
                            let mut acc = if args.len() >= 2 {
                                args[1].clone()
                            } else if let Some((_, last)) = iter.next() {
                                last
                            } else {
                                return Err(JsError::Runtime("Reduce of empty array with no initial value".into()));
                            };
                            for (idx, item) in iter {
                                acc = self.invoke_fn(
                                    chunk,
                                    &cb,
                                    vec![acc, item, JsValue::Number(idx as f64), arr_val.clone()],
                                    remaining_steps,
                                )?;
                            }
                            acc
                        }
                        (JsValue::Array(mut items), "toSpliced") => {
                            let len = items.len() as isize;
                            let start_raw = args.first().and_then(|v| v.as_number()).unwrap_or(0.0).trunc() as isize;
                            let start = if start_raw < 0 {
                                (len + start_raw).max(0) as usize
                            } else {
                                (start_raw as usize).min(items.len())
                            };
                            let del_count = if args.len() < 2 {
                                items.len().saturating_sub(start)
                            } else {
                                args[1].as_number().unwrap_or(0.0).max(0.0).trunc() as usize
                            };
                            let actual_del = del_count.min(items.len().saturating_sub(start));
                            let insert_items = if args.len() > 2 { &args[2..] } else { &[] };
                            items.splice(start..start + actual_del, insert_items.iter().cloned());
                            JsValue::Array(items)
                        }
                        (JsValue::Array(mut items), "concat") => {
                            for arg in args {
                                match arg {
                                    JsValue::Array(extra) => items.extend(extra),
                                    other => items.push(other),
                                }
                            }
                            JsValue::Array(items)
                        }
                        (JsValue::String(s), "trim") => JsValue::String(s.trim().to_string()),
                        (JsValue::String(s), "trimStart") => JsValue::String(s.trim_start().to_string()),
                        (JsValue::String(s), "trimEnd") => JsValue::String(s.trim_end().to_string()),
                        (JsValue::String(s), "toLowerCase") => JsValue::String(s.to_lowercase()),
                        (JsValue::String(s), "toUpperCase") => JsValue::String(s.to_uppercase()),
                        (JsValue::String(s), "includes") => {
                            let needle = args.first().map(|v| v.to_js_string()).unwrap_or_default();
                            JsValue::Bool(s.contains(&needle))
                        }
                        (JsValue::String(s), "indexOf") => {
                            let needle = args.first().map(|v| v.to_js_string()).unwrap_or_default();
                            JsValue::Number(s.find(&needle).map(|i| i as f64).unwrap_or(-1.0))
                        }
                        (JsValue::String(s), "startsWith") => {
                            let needle = args.first().map(|v| v.to_js_string()).unwrap_or_default();
                            JsValue::Bool(s.starts_with(&needle))
                        }
                        (JsValue::String(s), "endsWith") => {
                            let needle = args.first().map(|v| v.to_js_string()).unwrap_or_default();
                            JsValue::Bool(s.ends_with(&needle))
                        }
                        (JsValue::String(s), "replace") => {
                            let from = args.first().map(|v| v.to_js_string()).unwrap_or_default();
                            let to = args.get(1).map(|v| v.to_js_string()).unwrap_or_default();
                            JsValue::String(s.replacen(&from, &to, 1))
                        }
                        (JsValue::String(s), "replaceAll") => {
                            let from = args.first().map(|v| v.to_js_string()).unwrap_or_default();
                            let to = args.get(1).map(|v| v.to_js_string()).unwrap_or_default();
                            if from.is_empty() {
                                JsValue::String(s)
                            } else {
                                JsValue::String(s.replace(&from, &to))
                            }
                        }
                        (JsValue::String(s), "repeat") => {
                            let count = args
                                .first()
                                .and_then(|v| v.as_number())
                                .map(|n| n.max(0.0).min(1024.0) as usize)
                                .unwrap_or(0);
                            JsValue::String(s.repeat(count))
                        }
                        (JsValue::String(s), "padStart") => {
                            let target_len = args.first().and_then(|v| v.as_number()).unwrap_or(0.0).max(0.0) as usize;
                            let pad_str = args.get(1).map(|v| v.to_js_string()).unwrap_or_else(|| " ".to_string());
                            let char_count = s.chars().count();
                            if char_count >= target_len || pad_str.is_empty() {
                                JsValue::String(s)
                            } else {
                                let missing = target_len - char_count;
                                let mut padding = String::new();
                                while padding.chars().count() < missing {
                                    padding.push_str(&pad_str);
                                }
                                let padded_chars: String = padding.chars().take(missing).collect();
                                JsValue::String(format!("{}{}", padded_chars, s))
                            }
                        }
                        (JsValue::String(s), "padEnd") => {
                            let target_len = args.first().and_then(|v| v.as_number()).unwrap_or(0.0).max(0.0) as usize;
                            let pad_str = args.get(1).map(|v| v.to_js_string()).unwrap_or_else(|| " ".to_string());
                            let char_count = s.chars().count();
                            if char_count >= target_len || pad_str.is_empty() {
                                JsValue::String(s)
                            } else {
                                let missing = target_len - char_count;
                                let mut padding = String::new();
                                while padding.chars().count() < missing {
                                    padding.push_str(&pad_str);
                                }
                                let padded_chars: String = padding.chars().take(missing).collect();
                                JsValue::String(format!("{}{}", s, padded_chars))
                            }
                        }
                        (JsValue::String(s), "charAt") => {
                            let idx = args.first().and_then(|v| v.as_number()).unwrap_or(0.0);
                            let out = if idx < 0.0 {
                                String::new()
                            } else {
                                s.chars().nth(idx as usize).map(|c| c.to_string()).unwrap_or_default()
                            };
                            JsValue::String(out)
                        }
                        (JsValue::String(s), "at") => {
                            let chars: Vec<char> = s.chars().collect();
                            let len = chars.len() as isize;
                            let idx = args.first().and_then(|v| v.as_number()).unwrap_or(0.0).trunc() as isize;
                            let resolved = if idx < 0 { len + idx } else { idx };
                            if resolved < 0 || resolved >= len {
                                JsValue::Undefined
                            } else {
                                JsValue::String(chars[resolved as usize].to_string())
                            }
                        }
                        (JsValue::String(s), "charCodeAt") => {
                            let idx = args.first().and_then(|v| v.as_number()).unwrap_or(0.0);
                            let code = if idx < 0.0 {
                                f64::NAN
                            } else {
                                s.chars().nth(idx as usize).map(|c| c as u32 as f64).unwrap_or(f64::NAN)
                            };
                            JsValue::Number(code)
                        }
                        (JsValue::String(s), "codePointAt") => {
                            let idx = args.first().and_then(|v| v.as_number()).unwrap_or(0.0);
                            if idx < 0.0 {
                                JsValue::Undefined
                            } else if let Some(ch) = s.chars().nth(idx as usize) {
                                JsValue::Number(ch as u32 as f64)
                            } else {
                                JsValue::Undefined
                            }
                        }

                        (JsValue::String(s), "split") => {
                            let sep = args.first().map(|v| v.to_js_string()).unwrap_or_default();
                            let parts = if sep.is_empty() {
                                s.chars().map(|c| JsValue::String(c.to_string())).collect()
                            } else {
                                s.split(&sep).map(|p| JsValue::String(p.to_string())).collect()
                            };
                            JsValue::Array(parts)
                        }
                        (JsValue::String(s), "slice") => {
                            let chars: Vec<char> = s.chars().collect();
                            let len = chars.len() as isize;
                            let norm = |raw: f64| -> usize {
                                let i = raw.trunc() as isize;
                                if i < 0 { (len + i).max(0) as usize } else { (i as usize).min(chars.len()) }
                            };
                            let start = args.first().and_then(|v| v.as_number()).map(norm).unwrap_or(0);
                            let end = args.get(1).and_then(|v| v.as_number()).map(norm).unwrap_or(chars.len());
                            if end <= start {
                                JsValue::String(String::new())
                            } else {
                                JsValue::String(chars[start..end].iter().collect())
                            }
                        }
                        (JsValue::String(s), "substring") => {
                            let chars: Vec<char> = s.chars().collect();
                            let clamp_idx = |raw: f64| -> usize {
                                (raw.max(0.0).trunc() as usize).min(chars.len())
                            };
                            let mut a = args.first().and_then(|v| v.as_number()).map(clamp_idx).unwrap_or(0);
                            let mut b = args.get(1).and_then(|v| v.as_number()).map(clamp_idx).unwrap_or(chars.len());
                            if a > b {
                                std::mem::swap(&mut a, &mut b);
                            }
                            JsValue::String(chars[a..b].iter().collect())
                        }
                        (JsValue::String(mut s), "concat") => {
                            for arg in args {
                                s.push_str(&arg.to_js_string());
                            }
                            JsValue::String(s)
                        }
                        _ => JsValue::Undefined,
                    };
                    self.stack.push(res);
                }
                OpCode::CallBuiltin(name, arg_count) => {
                    if self.stack.len() < *arg_count {
                        return Err(JsError::StackUnderflow);
                    }
                    let split_at = self.stack.len() - *arg_count;
                    let args = self.stack.split_off(split_at);
                    let res = match name.as_str() {
                        "Object.keys" => match args.first() {
                            Some(JsValue::Object(map)) => {
                                JsValue::Array(map.keys().map(|k| JsValue::String(k.clone())).collect())
                            }
                            _ => JsValue::Array(Vec::new()),
                        },
                        "Object.values" => match args.first() {
                            Some(JsValue::Object(map)) => JsValue::Array(map.values().cloned().collect()),
                            _ => JsValue::Array(Vec::new()),
                        },
                        "Object.entries" => match args.first() {
                            Some(JsValue::Object(map)) => JsValue::Array(
                                map.iter()
                                    .map(|(k, v)| JsValue::Array(vec![JsValue::String(k.clone()), v.clone()]))
                                    .collect(),
                            ),
                            _ => JsValue::Array(Vec::new()),
                        },
                        "Object.fromEntries" => {
                            let mut map = BTreeMap::new();
                            if let Some(JsValue::Array(pairs)) = args.first() {
                                for pair in pairs {
                                    if let JsValue::Array(kv) = pair {
                                        if let Some(k) = kv.first() {
                                            let v = kv.get(1).cloned().unwrap_or(JsValue::Undefined);
                                            map.insert(k.to_js_string(), v);
                                        }
                                    }
                                }
                            }
                            JsValue::Object(map)
                        }
                        "Object.assign" => {
                            let mut map = match args.first() {
                                Some(JsValue::Object(m)) => m.clone(),
                                _ => BTreeMap::new(),
                            };
                            for src in args.iter().skip(1) {
                                if let JsValue::Object(src_map) = src {
                                    for (k, v) in src_map {
                                        map.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                            JsValue::Object(map)
                        }
                        "Object.hasOwn" => match (args.first(), args.get(1)) {
                            (Some(JsValue::Object(map)), Some(key)) => {
                                JsValue::Bool(map.contains_key(&key.to_js_string()))
                            }
                            _ => JsValue::Bool(false),
                        },
                        "Object.is" => {
                            let a = args.first().unwrap_or(&JsValue::Undefined);
                            let b = args.get(1).unwrap_or(&JsValue::Undefined);
                            let same = match (a, b) {
                                (JsValue::Number(x), JsValue::Number(y)) => {
                                    if x.is_nan() && y.is_nan() {
                                        true
                                    } else if *x == 0.0 && *y == 0.0 {
                                        x.is_sign_positive() == y.is_sign_positive()
                                    } else {
                                        x == y
                                    }
                                }
                                _ => a == b,
                            };
                            JsValue::Bool(same)
                        }
                        "Object.groupBy" => {
                            let mut grouped: BTreeMap<String, Vec<JsValue>> = BTreeMap::new();
                            if let (Some(JsValue::Array(items)), Some(cb)) = (args.first().cloned(), args.get(1).cloned()) {
                                for (idx, item) in items.into_iter().enumerate() {
                                    let key = self
                                        .invoke_fn(chunk, &cb, vec![item.clone(), JsValue::Number(idx as f64)], remaining_steps)?
                                        .to_js_string();
                                    grouped.entry(key).or_default().push(item);
                                }
                            }
                            let out = grouped
                                .into_iter()
                                .map(|(k, v)| (k, JsValue::Array(v)))
                                .collect();
                            JsValue::Object(out)
                        }
                        "Array.isArray" => {
                            JsValue::Bool(matches!(args.first(), Some(JsValue::Array(_))))
                        }
                        "Array.of" => JsValue::Array(args),
                        "Array.from" => match args.first() {
                            Some(JsValue::Array(items)) => JsValue::Array(items.clone()),
                            Some(JsValue::String(s)) => JsValue::Array(
                                s.chars().map(|c| JsValue::String(c.to_string())).collect(),
                            ),
                            _ => JsValue::Array(Vec::new()),
                        },
                        "Number.isNaN" => match args.first() {
                            Some(JsValue::Number(n)) => JsValue::Bool(n.is_nan()),
                            _ => JsValue::Bool(false),
                        },
                        "Number.isFinite" => match args.first() {
                            Some(JsValue::Number(n)) => JsValue::Bool(n.is_finite()),
                            _ => JsValue::Bool(false),
                        },
                        "Number.isInteger" => match args.first() {
                            Some(JsValue::Number(n)) => JsValue::Bool(n.is_finite() && n.fract() == 0.0),
                            _ => JsValue::Bool(false),
                        },
                        "Number.isSafeInteger" => match args.first() {
                            Some(JsValue::Number(n)) => JsValue::Bool(
                                n.is_finite() && n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0,
                            ),
                            _ => JsValue::Bool(false),
                        },
                        "Number.parseInt" => {
                            let s = args.first().map(|v| v.to_js_string()).unwrap_or_default();
                            let t = s.trim_start();
                            let radix = args
                                .get(1)
                                .and_then(|v| v.as_number())
                                .map(|r| r.trunc() as i32)
                                .unwrap_or(0);
                            let (neg, body) = if let Some(rest) = t.strip_prefix('-') {
                                (true, rest)
                            } else if let Some(rest) = t.strip_prefix('+') {
                                (false, rest)
                            } else {
                                (false, t)
                            };
                            let (base, digits_src) = if (radix == 0 || radix == 16)
                                && (body.starts_with("0x") || body.starts_with("0X"))
                            {
                                (16u32, &body[2..])
                            } else if radix == 0 {
                                (10u32, body)
                            } else if (2..=36).contains(&radix) {
                                (radix as u32, body)
                            } else {
                                (0u32, "")
                            };
                            if base == 0 {
                                JsValue::Number(f64::NAN)
                            } else {
                                let valid: String = digits_src
                                    .chars()
                                    .take_while(|c| c.is_digit(base))
                                    .collect();
                                if valid.is_empty() {
                                    JsValue::Number(f64::NAN)
                                } else if let Ok(v) = i64::from_str_radix(&valid, base) {
                                    JsValue::Number(if neg { -(v as f64) } else { v as f64 })
                                } else {
                                    JsValue::Number(f64::NAN)
                                }
                            }
                        }
                        "Number.parseFloat" => {
                            let s = args.first().map(|v| v.to_js_string()).unwrap_or_default();
                            let t = s.trim_start();
                            let mut seen_dot = false;
                            let mut seen_sign = false;
                            let valid: String = t
                                .chars()
                                .enumerate()
                                .take_while(|&(idx, c)| {
                                    if c.is_ascii_digit() {
                                        true
                                    } else if (c == '+' || c == '-') && idx == 0 && !seen_sign {
                                        seen_sign = true;
                                        true
                                    } else if c == '.' && !seen_dot {
                                        seen_dot = true;
                                        true
                                    } else {
                                        false
                                    }
                                })
                                .map(|(_, c)| c)
                                .collect();
                            JsValue::Number(valid.parse::<f64>().unwrap_or(f64::NAN))
                        }
                        "String.fromCharCode" => {
                            let s: String = args
                                .iter()
                                .filter_map(|v| v.as_number())
                                .filter_map(|n| char::from_u32((n as i64 as u32) & 0xFFFF))
                                .collect();
                            JsValue::String(s)
                        }
                        "Math.floor" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.floor())
                        }
                        "Math.ceil" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.ceil())
                        }
                        "Math.round" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.round())
                        }
                        "Math.trunc" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.trunc())
                        }
                        "Math.sign" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            let s = if n.is_nan() {
                                f64::NAN
                            } else if n == 0.0 {
                                0.0
                            } else if n > 0.0 {
                                1.0
                            } else {
                                -1.0
                            };
                            JsValue::Number(s)
                        }
                        "Math.abs" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.abs())
                        }
                        "Math.sqrt" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.sqrt())
                        }
                        "Math.log" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.ln())
                        }
                        "Math.sin" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.sin())
                        }
                        "Math.cos" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.cos())
                        }
                        "Math.atan2" => {
                            let y = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            let x = args.get(1).and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(y.atan2(x))
                        }
                        "Math.hypot" => {
                            let sum_sq = args
                                .iter()
                                .filter_map(|v| v.as_number())
                                .fold(0.0_f64, |acc, v| acc + v * v);
                            JsValue::Number(sum_sq.sqrt())
                        }
                        "Math.pow" => {
                            let a = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            let b = args.get(1).and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(a.powf(b))
                        }
                        "Math.cbrt" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.cbrt())
                        }
                        "Math.imul" => {
                            let a = args.first().and_then(|v| v.as_number()).unwrap_or(0.0) as i64 as i32;
                            let b = args.get(1).and_then(|v| v.as_number()).unwrap_or(0.0) as i64 as i32;
                            JsValue::Number(a.wrapping_mul(b) as f64)
                        }
                        "Math.clz32" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(0.0) as i64 as u32;
                            JsValue::Number(n.leading_zeros() as f64)
                        }
                        "Math.expm1" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.exp_m1())
                        }
                        "Math.log1p" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.ln_1p())
                        }
                        "Math.log2" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.log2())
                        }
                        "Math.log10" => {
                            let n = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            JsValue::Number(n.log10())
                        }
                        "Math.max" => {
                            let val = if args.is_empty() {
                                f64::NEG_INFINITY
                            } else {
                                args.iter()
                                    .filter_map(|v| v.as_number())
                                    .fold(f64::NEG_INFINITY, f64::max)
                            };
                            JsValue::Number(val)
                        }
                        "Math.min" => {
                            let val = if args.is_empty() {
                                f64::INFINITY
                            } else {
                                args.iter()
                                    .filter_map(|v| v.as_number())
                                    .fold(f64::INFINITY, f64::min)
                            };
                            JsValue::Number(val)
                        }
                        "Math.clamp" => {
                            let x = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            let lo = args.get(1).and_then(|v| v.as_number()).unwrap_or(f64::NEG_INFINITY);
                            let hi = args.get(2).and_then(|v| v.as_number()).unwrap_or(f64::INFINITY);
                            JsValue::Number(x.clamp(lo.min(hi), lo.max(hi)))
                        }
                        "Math.sumPrecise" => {
                            // Neumaier compensated summation (ES2025)
                            let mut sum = 0.0f64;
                            let mut comp = 0.0f64;
                            if let Some(JsValue::Array(items)) = args.first() {
                                for v in items {
                                    let x = v.as_number().unwrap_or(f64::NAN);
                                    let t = sum + x;
                                    if sum.abs() >= x.abs() {
                                        comp += (sum - t) + x;
                                    } else {
                                        comp += (x - t) + sum;
                                    }
                                    sum = t;
                                }
                            }
                            JsValue::Number(sum + comp)
                        }
                        "Math.f16round" => {
                            let x = args.first().and_then(|v| v.as_number()).unwrap_or(f64::NAN);
                            if !x.is_finite() || x == 0.0 {
                                JsValue::Number(x)
                            } else {
                                let sign = if x.is_sign_negative() { -1.0 } else { 1.0 };
                                let ax = x.abs();
                                if ax > 65504.0 {
                                    JsValue::Number(sign * f64::INFINITY)
                                } else if ax < 6.103515625e-5 {
                                    // Subnormal half-float grid step: 2^-24
                                    let step = 5.960464477539063e-8f64;
                                    JsValue::Number(sign * (ax / step).round() * step)
                                } else {
                                    let exp = ax.log2().floor();
                                    let step = (exp - 10.0).exp2();
                                    JsValue::Number(sign * (ax / step).round() * step)
                                }
                            }
                        }
                        "JSON.stringify" => args
                            .first()
                            .map(js_value_to_json)
                            .map(JsValue::String)
                            .unwrap_or(JsValue::Undefined),
                        "JSON.parse" => {
                            let src = args
                                .first()
                                .ok_or_else(|| JsError::Runtime("JSON.parse requires a string argument".into()))?
                                .to_js_string();
                            parse_json_value(&src)?
                        }
                        _ => JsValue::Undefined,
                    };
                    self.stack.push(res);
                }
                OpCode::Jump(target) => {
                    if *target > chunk.code.len() {
                        return Err(JsError::InvalidOpcode);
                    }
                    ip = *target;
                }
                OpCode::JumpIfFalse(target) => {
                    let cond = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    if !cond.is_truthy() {
                        if *target > chunk.code.len() {
                            return Err(JsError::InvalidOpcode);
                        }
                        ip = *target;
                    }
                }
                OpCode::JumpIfNotNullish(target) => {
                    let cond = self.stack.pop().ok_or(JsError::StackUnderflow)?;
                    if !matches!(cond, JsValue::Null | JsValue::Undefined) {
                        if *target > chunk.code.len() {
                            return Err(JsError::InvalidOpcode);
                        }
                        ip = *target;
                    }
                }
                OpCode::PushFn(target) => {
                    self.stack.push(JsValue::Function(*target));
                }
                OpCode::Call(target, arg_count) => {
                    if *target >= chunk.code.len() {
                        return Err(JsError::InvalidOpcode);
                    }
                    if self.frames.len() >= Self::MAX_CALL_DEPTH {
                        return Err(JsError::CallDepthExceeded);
                    }
                    if self.stack.len() < *arg_count {
                        return Err(JsError::StackUnderflow);
                    }
                    let split_at = self.stack.len() - *arg_count;
                    let args = self.stack.split_off(split_at);
                    let saved_locals = std::mem::replace(&mut self.locals, args);
                    self.frames.push(CallFrame { return_ip: ip, saved_locals });
                    ip = *target;
                }
                OpCode::CallValue(slot, arg_count) => {
                    if self.frames.len() >= Self::MAX_CALL_DEPTH {
                        return Err(JsError::CallDepthExceeded);
                    }
                    if self.stack.len() < *arg_count {
                        return Err(JsError::StackUnderflow);
                    }
                    let target = match self.locals.get(*slot) {
                        Some(JsValue::Function(t)) => *t,
                        _ => return Err(JsError::Runtime("Called value is not a function".into())),
                    };
                    if target >= chunk.code.len() {
                        return Err(JsError::InvalidOpcode);
                    }
                    let split_at = self.stack.len() - *arg_count;
                    let args = self.stack.split_off(split_at);
                    let saved_locals = std::mem::replace(&mut self.locals, args);
                    self.frames.push(CallFrame { return_ip: ip, saved_locals });
                    ip = target;
                }
                OpCode::Ret => {
                    let ret_val = self.stack.pop().unwrap_or(JsValue::Undefined);
                    if let Some(frame) = self.frames.pop() {
                        self.locals = frame.saved_locals;
                        if frame.return_ip == usize::MAX {
                            return Ok(ret_val);
                        }
                        self.stack.push(ret_val);
                        ip = frame.return_ip;
                    } else {
                        return Ok(ret_val);
                    }
                }
                OpCode::Return => {
                    return Ok(self.stack.pop().unwrap_or(JsValue::Undefined));
                }
            }
        }
        Ok(self.stack.pop().unwrap_or(JsValue::Undefined))
    }
}

fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn js_value_to_json(val: &JsValue) -> String {
    let mut out = String::new();
    match val {
        JsValue::Null | JsValue::Undefined | JsValue::Function(_) => out.push_str("null"),
        JsValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsValue::Number(n) => {
            if n.is_finite() {
                out.push_str(&val.to_js_string());
            } else {
                out.push_str("null");
            }
        }
        JsValue::String(s) => push_json_escaped(&mut out, s),
        JsValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&js_value_to_json(item));
            }
            out.push(']');
        }
        JsValue::Object(map) => {
            out.push('{');
            let mut first = true;
            for (k, v) in map {
                if matches!(v, JsValue::Undefined | JsValue::Function(_)) {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                push_json_escaped(&mut out, k);
                out.push(':');
                out.push_str(&js_value_to_json(v));
            }
            out.push('}');
        }
    }
    out
}

struct JsonValueParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonValueParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_string(&mut self) -> Result<String, JsError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(JsError::Runtime("Expected '\"' in JSON".into()));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(JsError::Runtime("Unterminated escape in JSON".into()));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => out.push(other as char),
                }
            } else {
                let ch = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| JsError::Runtime("Invalid UTF-8 in JSON".into()))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JsError::Runtime("Unterminated JSON string".into()))
    }

    fn parse_value(&mut self) -> Result<JsValue, JsError> {
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(JsError::Runtime("Unexpected end of JSON".into()));
        };
        match b {
            b'"' => self.parse_string().map(JsValue::String),
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                let mut map = BTreeMap::new();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(JsValue::Object(map));
                }
                loop {
                    self.skip_ws();
                    let k = self.parse_string()?;
                    self.skip_ws();
                    if self.bytes.get(self.pos) != Some(&b':') {
                        return Err(JsError::Runtime("Expected ':' in JSON object".into()));
                    }
                    self.pos += 1;
                    let v = self.parse_value()?;
                    map.insert(k, v);
                    self.skip_ws();
                    match self.bytes.get(self.pos) {
                        Some(&b',') => self.pos += 1,
                        Some(&b'}') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err(JsError::Runtime("Expected ',' or '}' in JSON object".into())),
                    }
                }
                Ok(JsValue::Object(map))
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                let mut items = Vec::new();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Ok(JsValue::Array(items));
                }
                loop {
                    let v = self.parse_value()?;
                    items.push(v);
                    self.skip_ws();
                    match self.bytes.get(self.pos) {
                        Some(&b',') => self.pos += 1,
                        Some(&b']') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err(JsError::Runtime("Expected ',' or ']' in JSON array".into())),
                    }
                }
                Ok(JsValue::Array(items))
            }
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(JsValue::Bool(true))
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(JsValue::Bool(false))
            }
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(JsValue::Null)
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                if self.bytes.get(self.pos) == Some(&b'.') {
                    self.pos += 1;
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                if matches!(self.bytes.get(self.pos), Some(&b'e' | &b'E')) {
                    self.pos += 1;
                    if matches!(self.bytes.get(self.pos), Some(&b'+' | &b'-')) {
                        self.pos += 1;
                    }
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                let n = self.src[start..self.pos]
                    .parse::<f64>()
                    .map_err(|_| JsError::Runtime("Invalid number in JSON".into()))?;
                Ok(JsValue::Number(n))
            }
            _ => Err(JsError::Runtime("Unexpected token in JSON".into())),
        }
    }
}

fn parse_json_value(src: &str) -> Result<JsValue, JsError> {
    let mut parser = JsonValueParser {
        src,
        bytes: src.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsError::Runtime("Unexpected trailing data in JSON".into()));
    }
    Ok(val)
}

/// Host adapter boundary for plugging an external ES2024+ optimizing JIT (e.g. V8 / SpiderMonkey).
pub trait JsEngineBackend {
    fn engine_name(&self) -> &'static str;
    fn compile_tier(&self) -> JsCompileTier;
    fn eval_script(&mut self, source: &str) -> Result<JsValue, JsError>;
    fn eval_module(&mut self, specifier: &str, source: &str) -> Result<(), JsError>;
    fn call_global(&mut self, fn_name: &str, args: &[JsValue]) -> Result<JsValue, JsError>;
    fn collect_garbage(&mut self);
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Num(f64),
    Str(String),
    Let,
    Const,
    Var,
    Function,
    Return,
    If,
    Else,
    While,
    For,
    Break,
    Continue,
    TypeOf,
    True,
    False,
    Null,
    Undefined,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Question,
    QuestionQuestion,
    Colon,
    Dot,
    Plus,
    Minus,
    Star,
    StarStar,
    Slash,
    Percent,
    Bang,
    Eq,
    EqEq,
    EqEqEq,
    BangEq,
    BangEqEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    AndAnd,
    OrOr,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    PlusPlus,
    MinusMinus,
    BitAnd,
    BitOr,
    BitXor,
    Arrow,
    DotDotDot,
}

fn tokenize_js(src: &str) -> Result<Vec<Tok>, JsError> {
    let b = src.as_bytes();
    let len = b.len();
    let mut i = 0usize;
    let mut toks = Vec::new();
    while i < len {
        let ch = b[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if ch == b'/' && i + 1 < len && b[i + 1] == b'/' {
            while i < len && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < len && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            let quote = ch;
            i += 1;
            let mut s = String::new();
            while i < len && b[i] != quote {
                if b[i] == b'\\' && i + 1 < len {
                    i += 1;
                    match b[i] {
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        other => s.push(other as char),
                    }
                    i += 1;
                } else {
                    let rest = &src[i..];
                    if let Some(c) = rest.chars().next() {
                        s.push(c);
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
            }
            if i >= len {
                return Err(JsError::Runtime("Unterminated string literal".into()));
            }
            i += 1;
            toks.push(Tok::Str(s));
            continue;
        }
        if ch == b'`' {
            i += 1;
            toks.push(Tok::LParen);
            toks.push(Tok::Str(String::new()));
            let mut lit = String::new();
            let mut closed = false;
            while i < len {
                if b[i] == b'`' {
                    i += 1;
                    closed = true;
                    break;
                }
                if b[i] == b'$' && i + 1 < len && b[i + 1] == b'{' {
                    if !lit.is_empty() {
                        toks.push(Tok::Plus);
                        toks.push(Tok::Str(std::mem::take(&mut lit)));
                    }
                    i += 2;
                    let expr_start = i;
                    let mut depth = 1usize;
                    while i < len && depth > 0 {
                        if b[i] == b'"' || b[i] == b'\'' || b[i] == b'`' {
                            let q = b[i];
                            i += 1;
                            while i < len && b[i] != q {
                                if b[i] == b'\\' && i + 1 < len {
                                    i += 2;
                                } else {
                                    i += 1;
                                }
                            }
                            if i < len {
                                i += 1;
                            }
                            continue;
                        }
                        if b[i] == b'{' {
                            depth += 1;
                        } else if b[i] == b'}' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        i += 1;
                    }
                    if depth != 0 {
                        return Err(JsError::Runtime("Unterminated template interpolation".into()));
                    }
                    let inner_toks = tokenize_js(&src[expr_start..i])?;
                    i += 1; // skip '}'
                    toks.push(Tok::Plus);
                    toks.push(Tok::LParen);
                    toks.extend(inner_toks);
                    toks.push(Tok::RParen);
                } else if b[i] == b'\\' && i + 1 < len {
                    i += 1;
                    match b[i] {
                        b'n' => lit.push('\n'),
                        b'r' => lit.push('\r'),
                        b't' => lit.push('\t'),
                        other => lit.push(other as char),
                    }
                    i += 1;
                } else {
                    let rest = &src[i..];
                    if let Some(c) = rest.chars().next() {
                        lit.push(c);
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
            }
            if !closed {
                return Err(JsError::Runtime("Unterminated template literal".into()));
            }
            if !lit.is_empty() {
                toks.push(Tok::Plus);
                toks.push(Tok::Str(lit));
            }
            toks.push(Tok::RParen);
            continue;
        }
        if ch.is_ascii_digit() {
            let start = i;
            while i < len && (b[i].is_ascii_digit() || b[i] == b'.') {
                i += 1;
            }
            if i < len && (b[i] == b'e' || b[i] == b'E') {
                let exp_pos = i;
                if exp_pos + 1 < len && b[exp_pos + 1].is_ascii_digit() {
                    i += 1;
                    while i < len && b[i].is_ascii_digit() {
                        i += 1;
                    }
                } else if exp_pos + 2 < len
                    && (b[exp_pos + 1] == b'+' || b[exp_pos + 1] == b'-')
                    && b[exp_pos + 2].is_ascii_digit()
                {
                    i += 2;
                    while i < len && b[i].is_ascii_digit() {
                        i += 1;
                    }
                }
            }
            let num = src[start..i].parse::<f64>().map_err(|_| JsError::Runtime("Invalid number".into()))?;
            toks.push(Tok::Num(num));
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == b'_' || ch == b'$' {
            let start = i;
            while i < len && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            let kw = match &src[start..i] {
                "let" => Tok::Let,
                "const" => Tok::Const,
                "var" => Tok::Var,
                "function" => Tok::Function,
                "return" => Tok::Return,
                "if" => Tok::If,
                "else" => Tok::Else,
                "while" => Tok::While,
                "for" => Tok::For,
                "break" => Tok::Break,
                "continue" => Tok::Continue,
                "typeof" => Tok::TypeOf,
                "true" => Tok::True,
                "false" => Tok::False,
                "null" => Tok::Null,
                "undefined" => Tok::Undefined,
                other => Tok::Ident(other.to_string()),
            };
            toks.push(kw);
            continue;
        }
        let rem = &src[i..];
        let matched = if rem.starts_with("...") {
            i += 3; Some(Tok::DotDotDot)
        } else if rem.starts_with("===") {
            i += 3; Some(Tok::EqEqEq)
        } else if rem.starts_with("!==") {
            i += 3; Some(Tok::BangEqEq)
        } else if rem.starts_with("==") {
            i += 2; Some(Tok::EqEq)
        } else if rem.starts_with("!=") {
            i += 2; Some(Tok::BangEq)
        } else if rem.starts_with("<=") {
            i += 2; Some(Tok::LtEq)
        } else if rem.starts_with(">=") {
            i += 2; Some(Tok::GtEq)
        } else if rem.starts_with("&&") {
            i += 2; Some(Tok::AndAnd)
        } else if rem.starts_with("||") {
            i += 2; Some(Tok::OrOr)
        } else if rem.starts_with("??") {
            i += 2; Some(Tok::QuestionQuestion)
        } else if rem.starts_with("**") {
            i += 2; Some(Tok::StarStar)
        } else if rem.starts_with("+=") {
            i += 2; Some(Tok::PlusEq)
        } else if rem.starts_with("-=") {
            i += 2; Some(Tok::MinusEq)
        } else if rem.starts_with("*=") {
            i += 2; Some(Tok::StarEq)
        } else if rem.starts_with("/=") {
            i += 2; Some(Tok::SlashEq)
        } else if rem.starts_with("%=") {
            i += 2; Some(Tok::PercentEq)
        } else if rem.starts_with("++") {
            i += 2; Some(Tok::PlusPlus)
        } else if rem.starts_with("--") {
            i += 2; Some(Tok::MinusMinus)
        } else if rem.starts_with("=>") {
            i += 2; Some(Tok::Arrow)
        } else {
            None
        };
        if let Some(t) = matched {
            toks.push(t);
            continue;
        }
        let single = match ch {
            b'(' => Tok::LParen,
            b')' => Tok::RParen,
            b'{' => Tok::LBrace,
            b'}' => Tok::RBrace,
            b'[' => Tok::LBracket,
            b']' => Tok::RBracket,
            b',' => Tok::Comma,
            b';' => Tok::Semi,
            b'?' => Tok::Question,
            b':' => Tok::Colon,
            b'.' => Tok::Dot,
            b'+' => Tok::Plus,
            b'-' => Tok::Minus,
            b'*' => Tok::Star,
            b'/' => Tok::Slash,
            b'%' => Tok::Percent,
            b'!' => Tok::Bang,
            b'=' => Tok::Eq,
            b'<' => Tok::Lt,
            b'>' => Tok::Gt,
            b'&' => Tok::BitAnd,
            b'|' => Tok::BitOr,
            b'^' => Tok::BitXor,
            other => return Err(JsError::Runtime(format!("Unexpected character '{}'", other as char))),
        };
        toks.push(single);
        i += 1;
    }
    Ok(toks)
}

struct DeferredFn {
    name: String,
    params: Vec<String>,
    body_toks: Vec<Tok>,
    is_expr_body: bool,
}

struct Compiler {
    toks: Vec<Tok>,
    pos: usize,
    chunk: BytecodeChunk,
    fn_ips: HashMap<String, usize>,
    call_patches: Vec<(usize, String, usize)>,
    fn_value_patches: Vec<(usize, String)>,
    deferred_fns: Vec<DeferredFn>,
    next_arrow_id: usize,
    loop_breaks: Vec<Vec<usize>>,
    loop_continues: Vec<Vec<usize>>,
}

impl Compiler {
    fn new(toks: Vec<Tok>) -> Self {
        Self {
            toks,
            pos: 0,
            chunk: BytecodeChunk::default(),
            fn_ips: HashMap::new(),
            call_patches: Vec::new(),
            fn_value_patches: Vec::new(),
            deferred_fns: Vec::new(),
            next_arrow_id: 0,
            loop_breaks: Vec::new(),
            loop_continues: Vec::new(),
        }
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, expected: &Tok) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &Tok, msg: &str) -> Result<(), JsError> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(JsError::Runtime(msg.into()))
        }
    }

    fn alloc_local(locals: &mut HashMap<String, usize>, name: &str) -> usize {
        if let Some(&slot) = locals.get(name) {
            slot
        } else {
            let slot = locals.len();
            locals.insert(name.to_string(), slot);
            slot
        }
    }

    fn compile_program(&mut self) -> Result<BytecodeChunk, JsError> {
        let mut globals = HashMap::new();
        let mut last_was_expr = false;

        while self.pos < self.toks.len() {
            if self.peek() == Some(&Tok::Function) {
                self.pos += 1;
                let name = match self.next() {
                    Some(Tok::Ident(n)) => n,
                    _ => return Err(JsError::Runtime("Expected function name".into())),
                };
                self.expect(&Tok::LParen, "Expected '('")?;
                let mut params = Vec::new();
                while self.peek() != Some(&Tok::RParen) {
                    match self.next() {
                        Some(Tok::Ident(p)) => params.push(p),
                        _ => return Err(JsError::Runtime("Expected parameter name".into())),
                    }
                    if !self.eat(&Tok::Comma) {
                        break;
                    }
                }
                self.expect(&Tok::RParen, "Expected ')'")?;
                self.expect(&Tok::LBrace, "Expected '{'")?;
                let body_start = self.pos;
                let mut depth = 1usize;
                while self.pos < self.toks.len() && depth > 0 {
                    match self.next() {
                        Some(Tok::LBrace) => depth += 1,
                        Some(Tok::RBrace) => depth -= 1,
                        None => break,
                        _ => {}
                    }
                }
                if depth != 0 {
                    return Err(JsError::Runtime("Unterminated function body".into()));
                }
                let body_end = self.pos - 1;
                self.deferred_fns.push(DeferredFn {
                    name,
                    params,
                    body_toks: self.toks[body_start..body_end].to_vec(),
                    is_expr_body: false,
                });
                continue;
            }
            if last_was_expr {
                self.chunk.emit(OpCode::Pop);
            }
            last_was_expr = self.compile_stmt(&mut globals, false)?;
        }

        if !last_was_expr {
            let cu = self.chunk.add_const(JsValue::Undefined);
            self.chunk.emit(OpCode::PushConst(cu));
        }
        self.chunk.emit(OpCode::Return);

        let saved_toks = std::mem::take(&mut self.toks);
        let saved_pos = self.pos;
        let mut fn_idx = 0usize;
        while fn_idx < self.deferred_fns.len() {
            let def = std::mem::replace(
                &mut self.deferred_fns[fn_idx],
                DeferredFn {
                    name: String::new(),
                    params: Vec::new(),
                    body_toks: Vec::new(),
                    is_expr_body: false,
                },
            );
            fn_idx += 1;
            let fn_ip = self.chunk.code.len();
            self.fn_ips.insert(def.name, fn_ip);
            let mut fn_locals = HashMap::new();
            for p in def.params {
                Self::alloc_local(&mut fn_locals, &p);
            }
            self.toks = def.body_toks;
            self.pos = 0;
            if def.is_expr_body {
                self.compile_expr(&mut fn_locals)?;
                self.chunk.emit(OpCode::Ret);
            } else {
                while self.pos < self.toks.len() {
                    let pushed = self.compile_stmt(&mut fn_locals, true)?;
                    if pushed {
                        self.chunk.emit(OpCode::Pop);
                    }
                }
                let cu = self.chunk.add_const(JsValue::Undefined);
                self.chunk.emit(OpCode::PushConst(cu));
                self.chunk.emit(OpCode::Ret);
            }
        }
        self.toks = saved_toks;
        self.pos = saved_pos;

        for (code_idx, fn_name, argc) in &self.call_patches {
            let target = *self
                .fn_ips
                .get(fn_name)
                .ok_or_else(|| JsError::Runtime(format!("Undefined function '{}'", fn_name)))?;
            self.chunk.code[*code_idx] = OpCode::Call(target, *argc);
        }
        for (code_idx, fn_name) in &self.fn_value_patches {
            let target = *self
                .fn_ips
                .get(fn_name)
                .ok_or_else(|| JsError::Runtime(format!("Undefined function '{}'", fn_name)))?;
            self.chunk.code[*code_idx] = OpCode::PushFn(target);
        }

        self.chunk.optimize();
        Ok(std::mem::take(&mut self.chunk))
    }

    fn compile_block(&mut self, locals: &mut HashMap<String, usize>, in_fn: bool) -> Result<(), JsError> {
        self.expect(&Tok::LBrace, "Expected '{'")?;
        while self.pos < self.toks.len() && self.peek() != Some(&Tok::RBrace) {
            let pushed = self.compile_stmt(locals, in_fn)?;
            if pushed {
                self.chunk.emit(OpCode::Pop);
            }
        }
        self.expect(&Tok::RBrace, "Expected '}'")
    }

    fn compile_stmt(&mut self, locals: &mut HashMap<String, usize>, in_fn: bool) -> Result<bool, JsError> {
        while self.eat(&Tok::Semi) {}
        let Some(tok) = self.peek().cloned() else {
            return Ok(false);
        };
        match tok {
            Tok::Let | Tok::Const | Tok::Var => {
                self.pos += 1;
                if self.eat(&Tok::LBracket) {
                    let mut bindings: Vec<Option<String>> = Vec::new();
                    while self.peek() != Some(&Tok::RBracket) {
                        if self.eat(&Tok::Comma) {
                            bindings.push(None);
                            continue;
                        }
                        match self.next() {
                            Some(Tok::Ident(n)) => bindings.push(Some(n)),
                            _ => return Err(JsError::Runtime("Expected destructuring identifier".into())),
                        }
                        if !self.eat(&Tok::Comma) {
                            break;
                        }
                    }
                    self.expect(&Tok::RBracket, "Expected ']'")?;
                    self.expect(&Tok::Eq, "Expected '=' in array destructuring")?;
                    self.compile_expr(locals)?;
                    for (idx, binding) in bindings.into_iter().enumerate() {
                        if let Some(name) = binding {
                            let slot = Self::alloc_local(locals, &name);
                            self.chunk.emit(OpCode::Dup);
                            let ci = self.chunk.add_const(JsValue::Number(idx as f64));
                            self.chunk.emit(OpCode::PushConst(ci));
                            self.chunk.emit(OpCode::GetIndex);
                            self.chunk.emit(OpCode::StoreLocal(slot));
                        }
                    }
                    self.chunk.emit(OpCode::Pop);
                    self.eat(&Tok::Semi);
                    return Ok(false);
                }
                if self.eat(&Tok::LBrace) {
                    let mut bindings: Vec<(String, String)> = Vec::new();
                    while self.peek() != Some(&Tok::RBrace) {
                        let key = match self.next() {
                            Some(Tok::Ident(k)) => k,
                            _ => return Err(JsError::Runtime("Expected property name in destructuring".into())),
                        };
                        let alias = if self.eat(&Tok::Colon) {
                            match self.next() {
                                Some(Tok::Ident(a)) => a,
                                _ => return Err(JsError::Runtime("Expected alias identifier".into())),
                            }
                        } else {
                            key.clone()
                        };
                        bindings.push((key, alias));
                        if !self.eat(&Tok::Comma) {
                            break;
                        }
                    }
                    self.expect(&Tok::RBrace, "Expected '}'")?;
                    self.expect(&Tok::Eq, "Expected '=' in object destructuring")?;
                    self.compile_expr(locals)?;
                    for (key, alias) in bindings {
                        let slot = Self::alloc_local(locals, &alias);
                        self.chunk.emit(OpCode::Dup);
                        self.chunk.emit(OpCode::GetProp(key));
                        self.chunk.emit(OpCode::StoreLocal(slot));
                    }
                    self.chunk.emit(OpCode::Pop);
                    self.eat(&Tok::Semi);
                    return Ok(false);
                }
                let name = match self.next() {
                    Some(Tok::Ident(n)) => n,
                    _ => return Err(JsError::Runtime("Expected identifier".into())),
                };
                let slot = Self::alloc_local(locals, &name);
                if self.eat(&Tok::Eq) {
                    self.compile_expr(locals)?;
                } else {
                    let cu = self.chunk.add_const(JsValue::Undefined);
                    self.chunk.emit(OpCode::PushConst(cu));
                }
                self.chunk.emit(OpCode::StoreLocal(slot));
                self.eat(&Tok::Semi);
                Ok(false)
            }
            Tok::Return => {
                self.pos += 1;
                if matches!(self.peek(), None | Some(Tok::Semi) | Some(Tok::RBrace)) {
                    let cu = self.chunk.add_const(JsValue::Undefined);
                    self.chunk.emit(OpCode::PushConst(cu));
                } else {
                    self.compile_expr(locals)?;
                }
                self.eat(&Tok::Semi);
                self.chunk.emit(if in_fn { OpCode::Ret } else { OpCode::Return });
                Ok(false)
            }
            Tok::If => {
                self.pos += 1;
                self.expect(&Tok::LParen, "Expected '('")?;
                self.compile_expr(locals)?;
                self.expect(&Tok::RParen, "Expected ')'")?;
                let j_false_idx = self.chunk.code.len();
                self.chunk.emit(OpCode::JumpIfFalse(0));
                if self.peek() == Some(&Tok::LBrace) {
                    self.compile_block(locals, in_fn)?;
                } else if self.compile_stmt(locals, in_fn)? {
                    self.chunk.emit(OpCode::Pop);
                }
                if self.eat(&Tok::Else) {
                    let j_end_idx = self.chunk.code.len();
                    self.chunk.emit(OpCode::Jump(0));
                    let else_ip = self.chunk.code.len();
                    self.chunk.code[j_false_idx] = OpCode::JumpIfFalse(else_ip);
                    if self.peek() == Some(&Tok::LBrace) {
                        self.compile_block(locals, in_fn)?;
                    } else if self.compile_stmt(locals, in_fn)? {
                        self.chunk.emit(OpCode::Pop);
                    }
                    let end_ip = self.chunk.code.len();
                    self.chunk.code[j_end_idx] = OpCode::Jump(end_ip);
                } else {
                    let end_ip = self.chunk.code.len();
                    self.chunk.code[j_false_idx] = OpCode::JumpIfFalse(end_ip);
                }
                Ok(false)
            }
            Tok::Break => {
                self.pos += 1;
                let jmp_idx = self.chunk.code.len();
                self.chunk.emit(OpCode::Jump(0));
                if let Some(list) = self.loop_breaks.last_mut() {
                    list.push(jmp_idx);
                } else {
                    return Err(JsError::Runtime("Illegal break outside loop".into()));
                }
                self.eat(&Tok::Semi);
                Ok(false)
            }
            Tok::Continue => {
                self.pos += 1;
                let jmp_idx = self.chunk.code.len();
                self.chunk.emit(OpCode::Jump(0));
                if let Some(list) = self.loop_continues.last_mut() {
                    list.push(jmp_idx);
                } else {
                    return Err(JsError::Runtime("Illegal continue outside loop".into()));
                }
                self.eat(&Tok::Semi);
                Ok(false)
            }
            Tok::While => {
                self.pos += 1;
                let loop_start = self.chunk.code.len();
                self.expect(&Tok::LParen, "Expected '('")?;
                self.compile_expr(locals)?;
                self.expect(&Tok::RParen, "Expected ')'")?;
                let j_exit = self.chunk.code.len();
                self.chunk.emit(OpCode::JumpIfFalse(0));
                self.loop_breaks.push(Vec::new());
                self.loop_continues.push(Vec::new());
                self.compile_block(locals, in_fn)?;
                let breaks = self.loop_breaks.pop().unwrap_or_default();
                let continues = self.loop_continues.pop().unwrap_or_default();
                self.chunk.emit(OpCode::Jump(loop_start));
                let after = self.chunk.code.len();
                self.chunk.code[j_exit] = OpCode::JumpIfFalse(after);
                for idx in breaks {
                    self.chunk.code[idx] = OpCode::Jump(after);
                }
                for idx in continues {
                    self.chunk.code[idx] = OpCode::Jump(loop_start);
                }
                Ok(false)
            }
            Tok::For => {
                self.pos += 1;
                self.expect(&Tok::LParen, "Expected '('")?;
                if !self.eat(&Tok::Semi) {
                    if self.compile_stmt(locals, in_fn)? {
                        self.chunk.emit(OpCode::Pop);
                    }
                }
                let cond_ip = self.chunk.code.len();
                if self.eat(&Tok::Semi) {
                    let ct = self.chunk.add_const(JsValue::Bool(true));
                    self.chunk.emit(OpCode::PushConst(ct));
                } else {
                    self.compile_expr(locals)?;
                    self.expect(&Tok::Semi, "Expected ';'")?;
                }
                let j_exit = self.chunk.code.len();
                self.chunk.emit(OpCode::JumpIfFalse(0));
                // Capture step tokens until ')'
                let step_start = self.pos;
                let mut p_depth = 0usize;
                while self.pos < self.toks.len() {
                    if self.peek() == Some(&Tok::LParen) {
                        p_depth += 1;
                    } else if self.peek() == Some(&Tok::RParen) {
                        if p_depth == 0 {
                            break;
                        }
                        p_depth -= 1;
                    }
                    self.pos += 1;
                }
                let step_end = self.pos;
                self.expect(&Tok::RParen, "Expected ')'")?;
                self.loop_breaks.push(Vec::new());
                self.loop_continues.push(Vec::new());
                self.compile_block(locals, in_fn)?;
                let breaks = self.loop_breaks.pop().unwrap_or_default();
                let continues = self.loop_continues.pop().unwrap_or_default();
                let step_ip = self.chunk.code.len();
                if step_start < step_end {
                    let step_toks = self.toks[step_start..step_end].to_vec();
                    let saved_toks = std::mem::replace(&mut self.toks, step_toks);
                    let saved_pos = self.pos;
                    self.pos = 0;
                    if self.compile_stmt(locals, in_fn)? {
                        self.chunk.emit(OpCode::Pop);
                    }
                    self.toks = saved_toks;
                    self.pos = saved_pos;
                }
                self.chunk.emit(OpCode::Jump(cond_ip));
                let after = self.chunk.code.len();
                self.chunk.code[j_exit] = OpCode::JumpIfFalse(after);
                for idx in breaks {
                    self.chunk.code[idx] = OpCode::Jump(after);
                }
                for idx in continues {
                    self.chunk.code[idx] = OpCode::Jump(step_ip);
                }
                Ok(false)
            }
            _ => {
                // Assignments or expression statement
                if let Some(Tok::Ident(name)) = self.peek().cloned() {
                    if matches!(
                        self.toks.get(self.pos + 1),
                        Some(
                            Tok::Eq
                                | Tok::PlusEq
                                | Tok::MinusEq
                                | Tok::StarEq
                                | Tok::SlashEq
                                | Tok::PercentEq
                                | Tok::PlusPlus
                                | Tok::MinusMinus
                        )
                    ) {
                        self.pos += 1;
                        let slot = Self::alloc_local(locals, &name);
                        let op = self.next().unwrap();
                        match op {
                            Tok::Eq => self.compile_expr(locals)?,
                            Tok::PlusEq | Tok::MinusEq | Tok::StarEq | Tok::SlashEq | Tok::PercentEq => {
                                self.chunk.emit(OpCode::LoadLocal(slot));
                                self.compile_expr(locals)?;
                                self.chunk.emit(match op {
                                    Tok::PlusEq => OpCode::Add,
                                    Tok::MinusEq => OpCode::Sub,
                                    Tok::StarEq => OpCode::Mul,
                                    Tok::SlashEq => OpCode::Div,
                                    _ => OpCode::Mod,
                                });
                            }
                            Tok::PlusPlus | Tok::MinusMinus => {
                                self.chunk.emit(OpCode::LoadLocal(slot));
                                let c1 = self.chunk.add_const(JsValue::Number(1.0));
                                self.chunk.emit(OpCode::PushConst(c1));
                                self.chunk.emit(if op == Tok::PlusPlus { OpCode::Add } else { OpCode::Sub });
                            }
                            _ => {}
                        }
                        self.chunk.emit(OpCode::StoreLocal(slot));
                        self.eat(&Tok::Semi);
                        return Ok(false);
                    }
                    // Member assignment `obj.prop = val` or `arr[idx] = val` or `arr.push(val)`
                    if matches!(self.toks.get(self.pos + 1), Some(Tok::Dot | Tok::LBracket)) {
                        let save = self.pos;
                        self.pos += 1;
                        let slot = Self::alloc_local(locals, &name);
                        if self.eat(&Tok::Dot) {
                            if let Some(Tok::Ident(prop)) = self.next() {
                                if prop == "push" && self.eat(&Tok::LParen) {
                                    self.chunk.emit(OpCode::LoadLocal(slot));
                                    self.compile_expr(locals)?;
                                    self.expect(&Tok::RParen, "Expected ')'")?;
                                    self.chunk.emit(OpCode::ArrayPush);
                                    self.chunk.emit(OpCode::StoreLocal(slot));
                                    self.eat(&Tok::Semi);
                                    return Ok(false);
                                }
                                if self.eat(&Tok::Eq) {
                                    self.chunk.emit(OpCode::LoadLocal(slot));
                                    self.compile_expr(locals)?;
                                    self.chunk.emit(OpCode::SetProp(prop));
                                    self.chunk.emit(OpCode::StoreLocal(slot));
                                    self.eat(&Tok::Semi);
                                    return Ok(false);
                                }
                            }
                        } else if self.eat(&Tok::LBracket) {
                            self.chunk.emit(OpCode::LoadLocal(slot));
                            self.compile_expr(locals)?;
                            if self.eat(&Tok::RBracket) && self.eat(&Tok::Eq) {
                                self.compile_expr(locals)?;
                                self.chunk.emit(OpCode::SetIndex);
                                self.chunk.emit(OpCode::StoreLocal(slot));
                                self.eat(&Tok::Semi);
                                return Ok(false);
                            }
                        }
                        self.pos = save;
                    }
                }
                self.compile_expr(locals)?;
                self.eat(&Tok::Semi);
                Ok(true)
            }
        }
    }

    fn compile_expr(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_ternary(locals)
    }

    fn compile_ternary(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_nullish(locals)?;
        if self.eat(&Tok::Question) {
            let j_else = self.chunk.code.len();
            self.chunk.emit(OpCode::JumpIfFalse(0));
            self.compile_ternary(locals)?;
            self.expect(&Tok::Colon, "Expected ':' in ternary expression")?;
            let j_end = self.chunk.code.len();
            self.chunk.emit(OpCode::Jump(0));
            let else_ip = self.chunk.code.len();
            self.chunk.code[j_else] = OpCode::JumpIfFalse(else_ip);
            self.compile_ternary(locals)?;
            let end_ip = self.chunk.code.len();
            self.chunk.code[j_end] = OpCode::Jump(end_ip);
        }
        Ok(())
    }

    fn compile_nullish(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_or(locals)?;
        while self.eat(&Tok::QuestionQuestion) {
            self.chunk.emit(OpCode::Dup);
            let j_done = self.chunk.code.len();
            self.chunk.emit(OpCode::JumpIfNotNullish(0));
            self.chunk.emit(OpCode::Pop);
            self.compile_or(locals)?;
            let done_ip = self.chunk.code.len();
            self.chunk.code[j_done] = OpCode::JumpIfNotNullish(done_ip);
        }
        Ok(())
    }

    fn compile_or(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_and(locals)?;
        while self.eat(&Tok::OrOr) {
            self.chunk.emit(OpCode::Dup);
            let j_eval_rhs = self.chunk.code.len();
            self.chunk.emit(OpCode::JumpIfFalse(0));
            let j_done = self.chunk.code.len();
            self.chunk.emit(OpCode::Jump(0));
            let rhs_ip = self.chunk.code.len();
            self.chunk.code[j_eval_rhs] = OpCode::JumpIfFalse(rhs_ip);
            self.chunk.emit(OpCode::Pop);
            self.compile_and(locals)?;
            let done_ip = self.chunk.code.len();
            self.chunk.code[j_done] = OpCode::Jump(done_ip);
        }
        Ok(())
    }

    fn compile_and(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_bitor(locals)?;
        while self.eat(&Tok::AndAnd) {
            self.chunk.emit(OpCode::Dup);
            let j_done = self.chunk.code.len();
            self.chunk.emit(OpCode::JumpIfFalse(0));
            self.chunk.emit(OpCode::Pop);
            self.compile_bitor(locals)?;
            let done_ip = self.chunk.code.len();
            self.chunk.code[j_done] = OpCode::JumpIfFalse(done_ip);
        }
        Ok(())
    }

    fn compile_bitor(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_bitxor(locals)?;
        while self.eat(&Tok::BitOr) {
            self.compile_bitxor(locals)?;
            self.chunk.emit(OpCode::BitOr);
        }
        Ok(())
    }

    fn compile_bitxor(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_bitand(locals)?;
        while self.eat(&Tok::BitXor) {
            self.compile_bitand(locals)?;
            self.chunk.emit(OpCode::BitXor);
        }
        Ok(())
    }

    fn compile_bitand(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_eq(locals)?;
        while self.eat(&Tok::BitAnd) {
            self.compile_eq(locals)?;
            self.chunk.emit(OpCode::BitAnd);
        }
        Ok(())
    }

    fn compile_eq(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_cmp(locals)?;
        loop {
            if self.eat(&Tok::EqEq) {
                self.compile_cmp(locals)?;
                self.chunk.emit(OpCode::Equal);
            } else if self.eat(&Tok::EqEqEq) {
                self.compile_cmp(locals)?;
                self.chunk.emit(OpCode::StrictEqual);
            } else if self.eat(&Tok::BangEq) {
                self.compile_cmp(locals)?;
                self.chunk.emit(OpCode::Equal);
                self.chunk.emit(OpCode::Not);
            } else if self.eat(&Tok::BangEqEq) {
                self.compile_cmp(locals)?;
                self.chunk.emit(OpCode::StrictEqual);
                self.chunk.emit(OpCode::Not);
            } else {
                break;
            }
        }
        Ok(())
    }

    fn compile_cmp(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_add(locals)?;
        loop {
            if self.eat(&Tok::Lt) {
                self.compile_add(locals)?;
                self.chunk.emit(OpCode::LessThan);
            } else if self.eat(&Tok::LtEq) {
                self.compile_add(locals)?;
                self.chunk.emit(OpCode::LessOrEqual);
            } else if self.eat(&Tok::Gt) {
                self.compile_add(locals)?;
                self.chunk.emit(OpCode::GreaterThan);
            } else if self.eat(&Tok::GtEq) {
                self.compile_add(locals)?;
                self.chunk.emit(OpCode::GreaterOrEqual);
            } else {
                break;
            }
        }
        Ok(())
    }

    fn compile_add(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_mul(locals)?;
        loop {
            if self.eat(&Tok::Plus) {
                self.compile_mul(locals)?;
                self.chunk.emit(OpCode::Add);
            } else if self.eat(&Tok::Minus) {
                self.compile_mul(locals)?;
                self.chunk.emit(OpCode::Sub);
            } else {
                break;
            }
        }
        Ok(())
    }

    fn compile_mul(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_pow(locals)?;
        loop {
            if self.eat(&Tok::Star) {
                self.compile_pow(locals)?;
                self.chunk.emit(OpCode::Mul);
            } else if self.eat(&Tok::Slash) {
                self.compile_pow(locals)?;
                self.chunk.emit(OpCode::Div);
            } else if self.eat(&Tok::Percent) {
                self.compile_pow(locals)?;
                self.chunk.emit(OpCode::Mod);
            } else {
                break;
            }
        }
        Ok(())
    }

    fn compile_pow(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        self.compile_unary(locals)?;
        if self.eat(&Tok::StarStar) {
            self.compile_pow(locals)?;
            self.chunk.emit(OpCode::Pow);
        }
        Ok(())
    }

    fn compile_unary(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        if self.eat(&Tok::Bang) {
            self.compile_unary(locals)?;
            self.chunk.emit(OpCode::Not);
            return Ok(());
        }
        if self.eat(&Tok::TypeOf) {
            self.compile_unary(locals)?;
            self.chunk.emit(OpCode::TypeOf);
            return Ok(());
        }
        if self.eat(&Tok::Minus) {
            self.compile_unary(locals)?;
            self.chunk.emit(OpCode::Neg);
            return Ok(());
        }
        if self.eat(&Tok::Plus) {
            return self.compile_unary(locals);
        }
        self.compile_postfix(locals)
    }

    fn compile_postfix(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        if let Some(Tok::Ident(ns)) = self.peek().cloned() {
            if (ns == "Object"
                || ns == "Array"
                || ns == "Math"
                || ns == "Number"
                || ns == "String"
                || ns == "JSON")
                && self.toks.get(self.pos + 1) == Some(&Tok::Dot)
            {
                if let Some(Tok::Ident(member)) = self.toks.get(self.pos + 2).cloned() {
                    if self.toks.get(self.pos + 3) == Some(&Tok::LParen) {
                        self.pos += 4;
                        let mut argc = 0usize;
                        while self.peek() != Some(&Tok::RParen) {
                            self.compile_expr(locals)?;
                            argc += 1;
                            if !self.eat(&Tok::Comma) {
                                break;
                            }
                        }
                        self.expect(&Tok::RParen, "Expected ')'")?;
                        self.chunk.emit(OpCode::CallBuiltin(format!("{}.{}", ns, member), argc));
                        return self.compile_postfix_chain(locals);
                    }
                    let const_val = match (ns.as_str(), member.as_str()) {
                        ("Math", "PI") => Some(std::f64::consts::PI),
                        ("Math", "E") => Some(std::f64::consts::E),
                        ("Number", "MAX_SAFE_INTEGER") => Some(9_007_199_254_740_991.0),
                        ("Number", "MIN_SAFE_INTEGER") => Some(-9_007_199_254_740_991.0),
                        _ => None,
                    };
                    if let Some(num) = const_val {
                        self.pos += 3;
                        let idx = self.chunk.add_const(JsValue::Number(num));
                        self.chunk.emit(OpCode::PushConst(idx));
                        return self.compile_postfix_chain(locals);
                    }
                }
            }
            if self.toks.get(self.pos + 1) == Some(&Tok::LParen) {
                self.pos += 2;
                let mut argc = 0usize;
                while self.peek() != Some(&Tok::RParen) {
                    self.compile_expr(locals)?;
                    argc += 1;
                    if !self.eat(&Tok::Comma) {
                        break;
                    }
                }
                self.expect(&Tok::RParen, "Expected ')'")?;
                if let Some(&slot) = locals.get(&ns) {
                    self.chunk.emit(OpCode::CallValue(slot, argc));
                } else {
                    let call_idx = self.chunk.code.len();
                    self.call_patches.push((call_idx, ns, argc));
                    self.chunk.emit(OpCode::Call(0, argc));
                }
                return self.compile_postfix_chain(locals);
            }
        }
        self.compile_primary(locals)?;
        self.compile_postfix_chain(locals)
    }

    fn compile_postfix_chain(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        loop {
            if self.eat(&Tok::Dot) {
                let prop = match self.next() {
                    Some(Tok::Ident(p)) => p,
                    _ => return Err(JsError::Runtime("Expected property name".into())),
                };
                if self.eat(&Tok::LParen) {
                    let mut argc = 0usize;
                    while self.peek() != Some(&Tok::RParen) {
                        self.compile_expr(locals)?;
                        argc += 1;
                        if !self.eat(&Tok::Comma) {
                            break;
                        }
                    }
                    self.expect(&Tok::RParen, "Expected ')'")?;
                    self.chunk.emit(OpCode::MethodCall(prop, argc));
                } else {
                    self.chunk.emit(OpCode::GetProp(prop));
                }
            } else if self.eat(&Tok::LBracket) {
                self.compile_expr(locals)?;
                self.expect(&Tok::RBracket, "Expected ']'")?;
                self.chunk.emit(OpCode::GetIndex);
            } else {
                break;
            }
        }
        Ok(())
    }

    fn try_parse_arrow_params(&mut self) -> Option<Vec<String>> {
        let save = self.pos;
        if let Some(Tok::Ident(p)) = self.peek().cloned() {
            if self.toks.get(self.pos + 1) == Some(&Tok::Arrow) {
                self.pos += 2;
                return Some(vec![p]);
            }
        }
        if self.eat(&Tok::LParen) {
            let mut params = Vec::new();
            let mut valid = true;
            while self.peek() != Some(&Tok::RParen) {
                if let Some(Tok::Ident(p)) = self.next() {
                    params.push(p);
                    if !self.eat(&Tok::Comma) {
                        break;
                    }
                } else {
                    valid = false;
                    break;
                }
            }
            if valid && self.eat(&Tok::RParen) && self.eat(&Tok::Arrow) {
                return Some(params);
            }
        }
        self.pos = save;
        None
    }

    fn compile_primary(&mut self, locals: &mut HashMap<String, usize>) -> Result<(), JsError> {
        if let Some(params) = self.try_parse_arrow_params() {
            let arrow_name = format!("__arrow_{}", self.next_arrow_id);
            self.next_arrow_id += 1;
            let (body_toks, is_expr_body) = if self.eat(&Tok::LBrace) {
                let body_start = self.pos;
                let mut depth = 1usize;
                while self.pos < self.toks.len() && depth > 0 {
                    match self.next() {
                        Some(Tok::LBrace) => depth += 1,
                        Some(Tok::RBrace) => depth -= 1,
                        None => break,
                        _ => {}
                    }
                }
                if depth != 0 {
                    return Err(JsError::Runtime("Unterminated arrow function body".into()));
                }
                (self.toks[body_start..self.pos - 1].to_vec(), false)
            } else {
                let body_start = self.pos;
                let mut p_depth = 0usize;
                let mut b_depth = 0usize;
                let mut c_depth = 0usize;
                while self.pos < self.toks.len() {
                    match self.peek() {
                        Some(Tok::LParen) => p_depth += 1,
                        Some(Tok::RParen) => {
                            if p_depth == 0 {
                                break;
                            }
                            p_depth -= 1;
                        }
                        Some(Tok::LBracket) => b_depth += 1,
                        Some(Tok::RBracket) => {
                            if b_depth == 0 {
                                break;
                            }
                            b_depth -= 1;
                        }
                        Some(Tok::LBrace) => c_depth += 1,
                        Some(Tok::RBrace) => {
                            if c_depth == 0 {
                                break;
                            }
                            c_depth -= 1;
                        }
                        Some(Tok::Comma | Tok::Semi) if p_depth == 0 && b_depth == 0 && c_depth == 0 => {
                            break;
                        }
                        None => break,
                        _ => {}
                    }
                    self.pos += 1;
                }
                (self.toks[body_start..self.pos].to_vec(), true)
            };
            self.deferred_fns.push(DeferredFn {
                name: arrow_name.clone(),
                params,
                body_toks,
                is_expr_body,
            });
            let patch_idx = self.chunk.code.len();
            self.fn_value_patches.push((patch_idx, arrow_name));
            self.chunk.emit(OpCode::PushFn(0));
            return Ok(());
        }
        match self.next() {
            Some(Tok::Num(n)) => {
                let c = self.chunk.add_const(JsValue::Number(n));
                self.chunk.emit(OpCode::PushConst(c));
                Ok(())
            }
            Some(Tok::Str(s)) => {
                let c = self.chunk.add_const(JsValue::String(s));
                self.chunk.emit(OpCode::PushConst(c));
                Ok(())
            }
            Some(Tok::True) => {
                let c = self.chunk.add_const(JsValue::Bool(true));
                self.chunk.emit(OpCode::PushConst(c));
                Ok(())
            }
            Some(Tok::False) => {
                let c = self.chunk.add_const(JsValue::Bool(false));
                self.chunk.emit(OpCode::PushConst(c));
                Ok(())
            }
            Some(Tok::Null) => {
                let c = self.chunk.add_const(JsValue::Null);
                self.chunk.emit(OpCode::PushConst(c));
                Ok(())
            }
            Some(Tok::Undefined) => {
                let c = self.chunk.add_const(JsValue::Undefined);
                self.chunk.emit(OpCode::PushConst(c));
                Ok(())
            }
            Some(Tok::Ident(name)) => {
                let slot = Self::alloc_local(locals, &name);
                self.chunk.emit(OpCode::LoadLocal(slot));
                Ok(())
            }
            Some(Tok::LParen) => {
                self.compile_expr(locals)?;
                self.expect(&Tok::RParen, "Expected ')'")
            }
            Some(Tok::LBracket) => {
                let mut count = 0usize;
                let mut built_array = false;
                while self.peek() != Some(&Tok::RBracket) {
                    if self.eat(&Tok::DotDotDot) {
                        if !built_array {
                            self.chunk.emit(OpCode::MakeArray(count));
                            built_array = true;
                        }
                        self.compile_expr(locals)?;
                        self.chunk.emit(OpCode::ArraySpread);
                    } else {
                        self.compile_expr(locals)?;
                        if built_array {
                            self.chunk.emit(OpCode::ArrayPush);
                        } else {
                            count += 1;
                        }
                    }
                    if !self.eat(&Tok::Comma) {
                        break;
                    }
                }
                self.expect(&Tok::RBracket, "Expected ']'")?;
                if !built_array {
                    self.chunk.emit(OpCode::MakeArray(count));
                }
                Ok(())
            }
            Some(Tok::LBrace) => {
                let mut pairs = 0usize;
                while self.peek() != Some(&Tok::RBrace) {
                    let key = match self.next() {
                        Some(Tok::Ident(k)) | Some(Tok::Str(k)) => k,
                        _ => return Err(JsError::Runtime("Expected object key".into())),
                    };
                    self.expect(&Tok::Colon, "Expected ':'")?;
                    let ck = self.chunk.add_const(JsValue::String(key));
                    self.chunk.emit(OpCode::PushConst(ck));
                    self.compile_expr(locals)?;
                    pairs += 1;
                    if !self.eat(&Tok::Comma) {
                        break;
                    }
                }
                self.expect(&Tok::RBrace, "Expected '}'")?;
                self.chunk.emit(OpCode::MakeObject(pairs));
                Ok(())
            }
            _ => Err(JsError::Runtime("Unexpected token in expression".into())),
        }
    }
}

/// Compile a JavaScript snippet directly into an optimized `BytecodeChunk` supporting
/// variables, functions, objects, arrays, loops, and conditionals.
pub fn compile_script(source: &str) -> Result<BytecodeChunk, JsError> {
    let toks = tokenize_js(source)?;
    let mut compiler = Compiler::new(toks);
    let mut chunk = compiler.compile_program()?;
    chunk.optimize_full();
    Ok(chunk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytecode_vm_executes_locals_arithmetic_and_branch() {
        let mut chunk = BytecodeChunk::default();
        let c10 = chunk.add_const(JsValue::Number(10.0));
        let c32 = chunk.add_const(JsValue::Number(32.0));
        let c50 = chunk.add_const(JsValue::Number(50.0));
        let c_ok = chunk.add_const(JsValue::String("fast".into()));
        let c_no = chunk.add_const(JsValue::String("slow".into()));
        chunk.emit(OpCode::PushConst(c10));
        chunk.emit(OpCode::PushConst(c32));
        chunk.emit(OpCode::Add);
        chunk.emit(OpCode::StoreLocal(0));
        chunk.emit(OpCode::LoadLocal(0));
        chunk.emit(OpCode::PushConst(c50));
        chunk.emit(OpCode::LessThan);
        chunk.emit(OpCode::JumpIfFalse(10));
        chunk.emit(OpCode::PushConst(c_ok));
        chunk.emit(OpCode::Return);
        chunk.emit(OpCode::PushConst(c_no));
        chunk.emit(OpCode::Return);

        let mut vm = BytecodeVm::new(1);
        assert_eq!(vm.execute(&chunk).unwrap(), JsValue::String("fast".into()));
        assert_eq!(vm.locals[0], JsValue::Number(42.0));
    }

    #[test]
    fn bytecode_vm_enforces_step_limit_jump_bounds_and_string_coercion() {
        // Mixed string + number coercion
        let mut concat = BytecodeChunk::default();
        let cs = concat.add_const(JsValue::String("score: ".into()));
        let cn = concat.add_const(JsValue::Number(42.0));
        concat.emit(OpCode::PushConst(cs));
        concat.emit(OpCode::PushConst(cn));
        concat.emit(OpCode::Add);
        concat.emit(OpCode::Return);
        let mut vm = BytecodeVm::new(0);
        assert_eq!(vm.execute(&concat).unwrap(), JsValue::String("score: 42".into()));

        // Modulo and logical negation
        let mut ops = BytecodeChunk::default();
        let c10 = ops.add_const(JsValue::Number(10.0));
        let c3 = ops.add_const(JsValue::Number(3.0));
        ops.emit(OpCode::PushConst(c10));
        ops.emit(OpCode::PushConst(c3));
        ops.emit(OpCode::Mod);
        ops.emit(OpCode::Return);
        assert_eq!(vm.execute(&ops).unwrap(), JsValue::Number(1.0));

        let mut neg = BytecodeChunk::default();
        let cz = neg.add_const(JsValue::Number(0.0));
        neg.emit(OpCode::PushConst(cz));
        neg.emit(OpCode::Not);
        neg.emit(OpCode::Return);
        assert_eq!(vm.execute(&neg).unwrap(), JsValue::Bool(true));

        // Infinite loop guard
        let mut loop_chunk = BytecodeChunk::default();
        loop_chunk.emit(OpCode::Jump(0));
        assert_eq!(
            vm.execute_with_limit(&loop_chunk, 64),
            Err(JsError::Runtime("instruction step limit exceeded".into()))
        );

        // Out-of-bounds jump guard
        let mut bad_jump = BytecodeChunk::default();
        bad_jump.emit(OpCode::Jump(99));
        assert_eq!(vm.execute(&bad_jump), Err(JsError::InvalidOpcode));
    }

    #[test]
    fn bytecode_vm_supports_call_frames_arrays_and_constant_folding() {
        let mut chunk = BytecodeChunk::default();
        let c3 = chunk.add_const(JsValue::Number(3.0));
        let c4 = chunk.add_const(JsValue::Number(4.0));
        // main: push (3 + 4), call fn@5 with 1 arg, return
        chunk.emit(OpCode::PushConst(c3));
        chunk.emit(OpCode::PushConst(c4));
        chunk.emit(OpCode::Add);
        chunk.emit(OpCode::Call(5, 1));
        chunk.emit(OpCode::Return);
        // fn@5: [local0, 10][1] -> 10
        let c10 = chunk.add_const(JsValue::Number(10.0));
        let c0 = chunk.add_const(JsValue::Number(0.0));
        chunk.emit(OpCode::LoadLocal(0));
        chunk.emit(OpCode::PushConst(c10));
        chunk.emit(OpCode::MakeArray(2));
        chunk.emit(OpCode::PushConst(c0));
        chunk.emit(OpCode::GetIndex);
        chunk.emit(OpCode::Ret);

        let removed = chunk.optimize();
        assert_eq!(removed, 2);
        let mut vm = BytecodeVm::new(0);
        assert_eq!(vm.execute(&chunk).unwrap(), JsValue::Number(7.0));
    }

    #[test]
    fn bytecode_compiler_executes_functions_objects_and_loops() {
        let chunk = compile_script(
            r#"
            function addMul(a, b) {
                return (a + b) * 2;
            }
            let cfg = { factor: 3 };
            let nums = [1, 2];
            nums.push(4);
            let sum = 0;
            for (let i = 0; i < nums.length; i++) {
                sum += nums[i];
            }
            addMul(sum, cfg.factor);
            "#,
        )
        .unwrap();
        let mut vm = BytecodeVm::new(0);
        // (1 + 2 + 4 + 3) * 2 = 20
        assert_eq!(vm.execute(&chunk).unwrap(), JsValue::Number(20.0));
    }

    #[test]
    fn bytecode_compiler_supports_ternary_typeof_break_continue_and_methods() {
        let chunk = compile_script(
            r#"
            let total = 0;
            for (let i = 0; i < 8; i++) {
                if (i == 2) { continue; }
                if (i == 5) { break; }
                total += i;
            }
            let tags = "  Osmium,Engine  ".trim().toLowerCase().split(",");
            let joined = tags.slice(0, 2).join("-");
            typeof total === "number" ? joined + ":" + total : "bad";
            "#,
        )
        .unwrap();
        let mut vm = BytecodeVm::new(0);
        // total = 0 + 1 + 3 + 4 = 8
        assert_eq!(vm.execute(&chunk).unwrap(), JsValue::String("osmium-engine:8".into()));
    }

    #[test]
    fn v28_short_circuit_nullish_pow_and_builtins() {
        let chunk = compile_script(
            r#"
            let zero = 0;
            let safeGuard = zero !== 0 && (10 / zero) > 1;
            let label = "" || "osmium";
            let fallback = null ?? "v28";
            let nonNull = 0 ?? 99;
            let pwr = 2 ** 3 ** 2;
            let cfg = { alpha: 10, beta: 20 };
            let keys = Object.keys(cfg).join(",");
            let mx = Math.max(3, nonNull, 17);
            let okArr = Array.isArray(Object.values(cfg));
            (safeGuard ? "bad" : label) + "-" + fallback + "-" + pwr + "-" + keys + "-" + mx + "-" + okArr;
            "#,
        )
        .unwrap();
        let mut vm = BytecodeVm::new(0);
        assert_eq!(
            vm.execute(&chunk).unwrap(),
            JsValue::String("osmium-v28-512-alpha,beta-17-true".into())
        );
    }

    #[test]
    fn v29_object_entries_number_checks_trig_and_string_helpers() {
        let chunk = compile_script(
            r#"
            let pair = Object.entries({ os: 76 })[0];
            let code = String.fromCharCode(79, 115);
            let padded = "7".padStart(3, "0");
            let rep = "a-b-c".replaceAll("-", "_");
            let hyp = Math.hypot(3, 4);
            let okInt = Number.isInteger(hyp) && Number.isFinite(hyp) && !Number.isNaN(hyp);
            pair[0] + ":" + pair[1] + "|" + code + "|" + padded + "|" + rep + "|" + "!".repeat(2) + "|" + okInt;
            "#,
        )
        .unwrap();
        let mut vm = BytecodeVm::new(0);
        assert_eq!(
            vm.execute(&chunk).unwrap(),
            JsValue::String("os:76|Os|007|a_b_c|!!|true".into())
        );
    }

    #[test]
    fn v30_object_fromentries_hasown_at_flat_and_math() {
        let chunk = compile_script(
            r#"
            let obj = Object.fromEntries([["el", "Os"], ["num", 76]]);
            let has = Object.hasOwn(obj, "el") && !Object.hasOwn(obj, "missing");
            let flat = [1, [2, 3], [4]].flat();
            let last = flat.at(-1);
            let ch = "Osmium".at(-1);
            let cbrt = Math.cbrt(27);
            let imul = Math.imul(6, 7);
            let clz = Math.clz32(1);
            obj.el + obj.num + "|" + has + "|" + last + "|" + ch + "|" + cbrt + "|" + imul + "|" + clz;
            "#,
        )
        .unwrap();
        let mut vm = BytecodeVm::new(0);
        assert_eq!(
            vm.execute(&chunk).unwrap(),
            JsValue::String("Os76|true|4|m|3|42|31".into())
        );
    }

    #[test]
    fn v31_es2023_immutable_arrays_object_assign_and_number_parsers_work() {
        let chunk = compile_script(
            r#"
            let base = [3, 1, 2];
            let sorted = base.toSorted().join(",");
            let rev = base.toReversed().join(",");
            let patched = base.with(-1, 9).join(",");
            let lastIdx = [1, 2, 1, 3].lastIndexOf(1);
            let merged = Object.assign({ a: 1 }, { b: 2, a: 7 });
            let chars = Array.from("Os").join("-");
            let hex = Number.parseInt("0x2a", 16);
            let fl = Number.parseFloat("3.5px");
            let safe = Number.isSafeInteger(hex);
            let trimmed = "  osmium  ".trimStart().trimEnd();
            sorted + "|" + rev + "|" + patched + "|" + lastIdx + "|" + merged.a + ":" + merged.b + "|" + chars + "|" + hex + "|" + fl + "|" + safe + "|" + trimmed;
            "#,
        )
        .unwrap();
        let mut vm = BytecodeVm::new(0);
        assert_eq!(
            vm.execute(&chunk).unwrap(),
            JsValue::String("1,2,3|2,1,3|3,1,9|2|7:2|O-s|42|3.5|true|osmium".into())
        );
    }

    #[test]
    fn v32_arrow_functions_higher_order_arrays_and_math_object_is() {
        let chunk = compile_script(
            r#"
            const double = x => x * 2;
            const add = (a, b) => { return a + b; };
            let nums = [1, 2, 3, 4];
            let mapped = nums.map(double);
            let filtered = mapped.filter((v, i) => v >= 4 && i > 0);
            let total = filtered.reduce((acc, v) => acc + v, 10);
            let found = nums.find(x => x > 2);
            let foundIdx = nums.findIndex(x => x === 3);
            let flags = nums.some(x => x === 4) + ":" + nums.every(x => x > 0);
            let flatM = [1, 2].flatMap(x => [x, x * 10]).join(",");
            let filled = [0, 0, 0].fill(7, 1, 3).join(",");
            let isNan = Object.is(0 / 1, 0) && !Object.is(0, -0);
            let logs = Math.log2(8) + ":" + Math.log10(100);
            let cp = "Os".codePointAt(0);
            add(total, found) + "|" + foundIdx + "|" + flags + "|" + flatM + "|" + filled + "|" + isNan + "|" + logs + "|" + cp;
            "#,
        )
        .unwrap();
        let mut vm = BytecodeVm::new(0);
        // mapped=[2,4,6,8], filtered=[4,6,8], total=10+4+6+8=28, found=3 -> add(28,3)=31
        assert_eq!(
            vm.execute(&chunk).unwrap(),
            JsValue::String("31|2|true:true|1,10,2,20|0,7,7|true|3:2|79".into())
        );
    }

    #[test]
    fn v33_templates_destructuring_spread_findlast_tospliced_and_groupby_work() {
        let chunk = compile_script(
            r#"
            const [first, , third] = [10, 20, 30];
            const { name, ver: version } = { name: "Osmium", ver: "1.9" };
            let merged = [0, ...Array.of(first, third), 40];
            let lastHit = merged.findLast(x => x < 35);
            let lastIdx = merged.findLastIndex(x => x < 35);
            let spliced = [1, 2, 3, 4].toSpliced(1, 2, 9, 8).join(",");
            let revSum = [1, 2, 3].reduceRight((acc, x) => acc + "-" + x, "s");
            let groups = Object.groupBy([1, 2, 3, 4], x => x % 2 === 0 ? "even" : "odd");
            let sub = "OsmiumEngine".substring(6, 0).concat("!");
            `${name}/${version}:${lastHit}@${lastIdx}|${spliced}|${revSum}|${groups.even.join(",")}|${sub}`;
            "#,
        )
        .unwrap();
        let mut vm = BytecodeVm::new(0);
        assert_eq!(
            vm.execute(&chunk).unwrap(),
            JsValue::String("Osmium/1.9:30@2|1,9,8,4|s-3-2-1|2,4|Osmium!".into())
        );
    }

    #[test]
    fn v34_multipass_fold_compact_and_math_sum_precise_work() {
        let mut chunk = BytecodeChunk::default();
        let c1 = chunk.add_const(JsValue::Number(2.0));
        let c2 = chunk.add_const(JsValue::Number(3.0));
        let c4 = chunk.add_const(JsValue::Number(4.0));
        chunk.emit(OpCode::PushConst(c1));
        chunk.emit(OpCode::PushConst(c2));
        chunk.emit(OpCode::Add);
        chunk.emit(OpCode::PushConst(c4));
        chunk.emit(OpCode::Mul);
        chunk.emit(OpCode::Return);
        let saved = chunk.optimize_full();
        assert!(saved >= 4);
        assert_eq!(chunk.constants.len(), 1);
        assert_eq!(chunk.code.len(), 2);
        let mut vm = BytecodeVm::new(0);
        assert_eq!(vm.execute(&chunk).unwrap(), JsValue::Number(20.0));

        let compiled = compile_script(
            "Math.sumPrecise([1e16, 1, -1e16]) + '|' + Math.clamp(120, 0, 100) + '|' + (10 % 4 < 3)",
        )
        .unwrap();
        assert_eq!(
            vm.execute(&compiled).unwrap(),
            JsValue::String("1|100|true".into())
        );
    }

    #[test]
    fn v35_dead_jump_elimination_and_f16round_work() {
        let mut chunk = BytecodeChunk::default();
        let c = chunk.add_const(JsValue::Number(42.0));
        chunk.emit(OpCode::PushConst(c));
        chunk.emit(OpCode::Jump(2)); // Jump directly to Return -> eliminated
        chunk.emit(OpCode::Return);
        let removed = chunk.eliminate_dead_jumps();
        assert_eq!(removed, 1);
        assert_eq!(chunk.code.len(), 2);

        let mut vm = BytecodeVm::new(0);
        assert_eq!(vm.execute(&chunk).unwrap(), JsValue::Number(42.0));

        let compiled = compile_script("Math.f16round(1.337) + '|' + Math.f16round(70000)").unwrap();
        assert_eq!(
            vm.execute(&compiled).unwrap(),
            JsValue::String("1.3369140625|Infinity".into())
        );
    }

    #[test]
    fn v36_redundant_push_pop_elimination_works() {
        let mut chunk = BytecodeChunk::default();
        let dead = chunk.add_const(JsValue::Number(999.0));
        let live = chunk.add_const(JsValue::Number(7.0));
        chunk.emit(OpCode::PushConst(dead));
        chunk.emit(OpCode::Pop);
        chunk.emit(OpCode::PushConst(live));
        chunk.emit(OpCode::Return);
        let removed = chunk.optimize_full();
        assert_eq!(removed, 2);
        assert_eq!(chunk.code.len(), 2);
        assert_eq!(chunk.constants.len(), 1);

        let mut vm = BytecodeVm::new(0);
        assert_eq!(vm.execute(&chunk).unwrap(), JsValue::Number(7.0));
    }

    #[test]
    fn v37_unreachable_tail_elimination_works() {
        let mut chunk = BytecodeChunk::default();
        let live = chunk.add_const(JsValue::Number(12.0));
        let dead = chunk.add_const(JsValue::Number(99.0));
        chunk.emit(OpCode::PushConst(live));
        chunk.emit(OpCode::Return);
        chunk.emit(OpCode::PushConst(dead));
        chunk.emit(OpCode::Return);
        let removed = chunk.optimize_full();
        assert_eq!(removed, 2);
        assert_eq!(chunk.code.len(), 2);
        let mut vm = BytecodeVm::new(0);
        assert_eq!(vm.execute(&chunk).unwrap(), JsValue::Number(12.0));
    }

    #[test]
    fn v38_constant_not_folding_works() {
        let mut chunk = BytecodeChunk::default();
        let cf = chunk.add_const(JsValue::Bool(false));
        chunk.emit(OpCode::PushConst(cf));
        chunk.emit(OpCode::Not);
        chunk.emit(OpCode::Return);
        let saved = chunk.optimize_full();
        assert_eq!(saved, 1);
        assert_eq!(chunk.code.len(), 2);
        let mut vm = BytecodeVm::new(0);
        assert_eq!(vm.execute(&chunk).unwrap(), JsValue::Bool(true));
    }

    #[test]
    fn v39_neg_and_bitwise_constant_folding_work() {
        let mut chunk = BytecodeChunk::default();
        let c5 = chunk.add_const(JsValue::Number(5.0));
        let c3 = chunk.add_const(JsValue::Number(3.0));
        chunk.emit(OpCode::PushConst(c5));
        chunk.emit(OpCode::PushConst(c3));
        chunk.emit(OpCode::BitXor);
        chunk.emit(OpCode::Neg);
        chunk.emit(OpCode::Return);
        let saved = chunk.optimize_full();
        assert_eq!(saved, 3);
        assert_eq!(chunk.code.len(), 2);
        let mut vm = BytecodeVm::new(0);
        assert_eq!(vm.execute(&chunk).unwrap(), JsValue::Number(-6.0));
    }

    #[test]
    fn v40_json_stringify_parse_math_constants_and_compound_div_mod_work() {
        let chunk = compile_script(
            r#"
            let x = 20;
            x /= 4;
            x %= 3;
            let raw = JSON.stringify({ engine: "Osmium", items: [x, true, null] });
            let parsed = JSON.parse(raw);
            let piOk = Math.floor(Math.PI * 100) === 314 && Number.MAX_SAFE_INTEGER > 9007199254740990;
            parsed.engine + ":" + parsed.items.join(",") + "|" + piOk;
            "#,
        )
        .unwrap();
        let mut vm = BytecodeVm::new(0);
        assert_eq!(
            vm.execute(&chunk).unwrap(),
            JsValue::String("Osmium:2,true,null|true".into())
        );
    }

    #[test]
    fn v41_string_pad_start_end_work() {
        let chunk = compile_script(r#""7".padStart(3, "0") + "|" + "x".padEnd(4, "-")"#).unwrap();
        let mut vm = BytecodeVm::new(0);
        assert_eq!(
            vm.execute(&chunk).unwrap(),
            JsValue::String("007|x---".into())
        );
    }
}

