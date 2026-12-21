# ADR 0004: Thin native desktop shells over a single server-rendered dashboard

Status: Accepted (NK-916)
Date: 2026-12-20

## Context

Kaaval already ships an accessible, server-rendered Axum + Askama dashboard (`crates/web`) with zero required JavaScript build toolchain and a strict Content Security Policy. Users want desktop windows on macOS (and later Ubuntu/Windows) without losing independent background DNS filtering.

## Options considered

1. **Tauri shell**: Cross-platform Rust framework wrapping the system webview. Adds a Node/npm or bundler toolchain expectation, dozens of extra Rust crates, and separate IPC security surface.
2. **Thin native OS wrappers (`WKWebView` on macOS, `WebKitGTK` on Ubuntu)**: Minimal single-file Swift/C/Rust wrappers that embed the system webview pointed at the local authenticated dashboard while `launchd`/`systemd` owns the Rust daemon independently.

## Decision

Choose **thin native OS wrappers** (`WKWebView` on macOS in `apps/macos/`, `WebKitGTK` planned for Ubuntu):

- Preserves one server-rendered UI with no required JavaScript build step.
- Keeps the Rust workspace dependency graph small and auditable.
- Keeps DNS filtering completely independent of whether the desktop window is open, closed, or restarted (`NK-920`).
- Restricts embedded navigation strictly to the configured dashboard host/port (`NK-917`).
- Retains optional LAN HTTPS browser access for phones and tablets.

## Consequences

- macOS `apps/macos/Sources/KaavalMenuBar.swift` uses AppKit + SwiftUI + `WebKit` directly (no third-party packages).
- Ubuntu desktop packaging can follow the same pattern using system `WebKitGTK` and a `.desktop` launcher.
