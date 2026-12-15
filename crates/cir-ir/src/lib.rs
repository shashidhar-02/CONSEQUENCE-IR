//! Core semantic intermediate representation for Consequence-IR.
//!
//! This crate contains zero external dependencies and defines the canonical
//! semantic model, provenance rules, reversibility tiers, direct effect
//! taxonomy, budgets, authority/freshness metadata, and deterministic hashing.

pub mod hash;
pub mod json;
pub mod model;

pub use model::*;
