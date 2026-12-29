// SPDX-License-Identifier: MIT OR Apache-2.0
//! Abstract syntax tree (AST) definitions for WIMP (`wimp-core::ast`).

use crate::Span;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endianness {
    Big,
    Little,
    Unspecified,
}

#[derive(Debug, Clone)]
pub struct TypeRef {
    pub name: String,
    pub params: Vec<TypeRef>,
    pub is_untrusted: bool,
    pub is_secret: bool,
    pub array_len: Option<Box<Expr>>,
    pub span: Span,
}

impl TypeRef {
    pub fn label(&self) -> String {
        let mut s = String::new();
        if self.is_secret {
            s.push_str("secret ");
        }
        if self.is_untrusted {
            s.push_str("untrusted ");
        }
        if self.array_len.is_some() {
            s.push('[');
            s.push_str(&self.name);
            s.push_str("; ...]");
            return s;
        }
        s.push_str(&self.name);
        if !self.params.is_empty() {
            s.push('<');
            for (idx, p) in self.params.iter().enumerate() {
                if idx > 0 {
                    s.push_str(", ");
                }
                s.push_str(&p.label());
            }
            s.push('>');
        }
        s
    }
}

#[derive(Debug, Clone)]
pub enum Expr {
    IntLit {
        value: u128,
        raw: String,
        span: Span,
    },
    StrLit {
        value: String,
        span: Span,
    },
    BoolLit {
        value: bool,
        span: Span,
    },
    NoneLit {
        span: Span,
    },
    Ident {
        name: String,
        span: Span,
    },
    ListLit {
        elements: Vec<Expr>,
        span: Span,
    },
    FieldAccess {
        target: Box<Expr>,
        name: String,
        span: Span,
    },
    IndexExpr {
        target: Box<Expr>,
        index: Box<Expr>,
        span: Span,
    },
    CallExpr {
        callee: Box<Expr>,
        args: Vec<Expr>,
        kwargs: Vec<(String, Expr)>,
        span: Span,
    },
    PipeExpr {
        input: Box<Expr>,
        stage: String,
        target: String,
        span: Span,
    },
    RevealExpr {
        value: Box<Expr>,
        reason: Box<Expr>,
        is_unseal: bool,
        span: Span,
    },
    TryExpr {
        value: Box<Expr>,
        span: Span,
    },
    UnaryExpr {
        op: String,
        operand: Box<Expr>,
        span: Span,
    },
    BinaryExpr {
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
        span: Span,
    },
}

impl Expr {
    pub fn span(&self) -> &Span {
        match self {
            Expr::IntLit { span, .. }
            | Expr::StrLit { span, .. }
            | Expr::BoolLit { span, .. }
            | Expr::NoneLit { span }
            | Expr::Ident { span, .. }
            | Expr::ListLit { span, .. }
            | Expr::FieldAccess { span, .. }
            | Expr::IndexExpr { span, .. }
            | Expr::CallExpr { span, .. }
            | Expr::PipeExpr { span, .. }
            | Expr::RevealExpr { span, .. }
            | Expr::TryExpr { span, .. }
            | Expr::UnaryExpr { span, .. }
            | Expr::BinaryExpr { span, .. } => span,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MatchArm {
    pub pattern: Option<Expr>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Let {
        name: String,
        is_secret: bool,
        is_untrusted: bool,
        is_mut: bool,
        type_ann: Option<TypeRef>,
        value: Expr,
        span: Span,
    },
    Assign {
        name: String,
        op: String,
        value: Expr,
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    Expr {
        expr: Expr,
        span: Span,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
        span: Span,
    },
    Unsafe {
        body: Vec<Stmt>,
        span: Span,
    },
    Repeat {
        body: Vec<Stmt>,
        span: Span,
    },
    Match {
        expr: Expr,
        arms: Vec<MatchArm>,
        span: Span,
    },
    PacketField {
        name: String,
        type_ref: TypeRef,
        span: Span,
    },
    PacketAction {
        action: String,
        args: Vec<Expr>,
        span: Span,
    },
    Sink {
        kind: String,
        target: Option<Expr>,
        arg: Expr,
        span: Span,
    },
}

#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    pub type_ref: TypeRef,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct StructField {
    pub name: String,
    pub type_ref: TypeRef,
    pub is_redacted: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct StructDecl {
    pub name: String,
    pub fields: Vec<StructField>,
    pub derives: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum PacketOptionVal {
    Flag,
    Expr(Expr),
}

#[derive(Debug, Clone)]
pub struct PacketOption {
    pub key: String,
    pub value: PacketOptionVal,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct PacketDecl {
    pub name: String,
    pub is_wire: bool,
    pub options: Vec<PacketOption>,
    pub endian: Endianness,
    pub canonical_mode: Option<(String, Span)>,
    pub expand_budget: Option<u64>,
    pub has_budget: bool,
    pub reject_trailing: bool,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FnDecl {
    pub name: String,
    pub is_guard: bool,
    pub params: Vec<Param>,
    pub return_type: Option<TypeRef>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Program {
    pub filename: String,
    pub packets: Vec<PacketDecl>,
    pub structs: Vec<StructDecl>,
    pub functions: Vec<FnDecl>,
}
