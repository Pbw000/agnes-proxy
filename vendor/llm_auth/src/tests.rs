// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unit tests for every module.
//!
//! Kept in one place so the source files stay focused on implementation. Each
//! module's tests live in a sibling file that pulls in the module under test
//! with `use crate::<module>::*`.

mod challenge;
mod mac;
mod totp;
