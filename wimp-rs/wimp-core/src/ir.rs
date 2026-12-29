// SPDX-License-Identifier: MIT OR Apache-2.0
//! Typed intermediate representation (IR) for WIMP (`wimp-core::ir`).
//!
//! Single lowered source of truth consumed by audit JSON, SARIF 2.1.0, and codegen.

use crate::ast::Endianness;
use crate::{AuditEntry, CheckResult, Diagnostic, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrMode {
    Strict,
    CanonicalBuild,
    RawPreserving,
}

impl IrMode {
    pub fn as_str(self) -> &'static str {
        match self {
            IrMode::Strict => "strict",
            IrMode::CanonicalBuild => "canonical_build",
            IrMode::RawPreserving => "raw_preserving",
        }
    }
}

#[derive(Debug, Clone)]
pub struct IrField {
    pub name: String,
    pub type_name: String,
    pub is_array: bool,
    pub is_secret: bool,
    pub is_untrusted: bool,
    pub is_redacted: bool,
}

#[derive(Debug, Clone)]
pub struct IrLayout {
    pub name: String,
    pub is_wire: bool,
    pub endian: Endianness,
    pub mode: IrMode,
    pub expand_budget: Option<u64>,
    pub has_budget: bool,
    pub reject_trailing: bool,
    pub has_repeat: bool,
    pub fields: Vec<IrField>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct IrStruct {
    pub name: String,
    pub derives: Vec<String>,
    pub fields: Vec<IrField>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct IrParam {
    pub name: String,
    pub type_label: String,
    pub is_untrusted: bool,
    pub is_secret: bool,
}

#[derive(Debug, Clone)]
pub struct IrFunction {
    pub name: String,
    pub is_guard: bool,
    pub params: Vec<IrParam>,
    pub return_type: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct IrProgram {
    pub filename: String,
    pub layouts: Vec<IrLayout>,
    pub structs: Vec<IrStruct>,
    pub functions: Vec<IrFunction>,
    pub audit: Vec<AuditEntry>,
    pub diagnostics: Vec<Diagnostic>,
}

impl IrProgram {
    pub fn is_ok(&self) -> bool {
        !self.diagnostics.iter().any(|d| d.severity == "error")
    }

    pub fn to_check_result(&self) -> CheckResult {
        CheckResult {
            diagnostics: self.diagnostics.clone(),
            audit: self.audit.clone(),
            packets: self.layouts.iter().map(|l| l.name.clone()).collect(),
            structs: self.structs.iter().map(|s| s.name.clone()).collect(),
            functions: self.functions.iter().map(|f| f.name.clone()).collect(),
        }
    }

    pub fn to_audit_json(&self) -> String {
        self.to_check_result().to_audit_json(&self.filename)
    }

    pub fn to_sarif(&self) -> String {
        self.to_check_result().to_sarif()
    }
}
