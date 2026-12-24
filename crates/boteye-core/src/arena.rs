#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Hard resource caps ensuring Peak Heap stays strictly < 128 MiB even at 10,000 pages.
pub const MAX_RAW_HTML_BYTES: usize = 2 * 1024 * 1024; // 2 MiB post-decompression cap
pub const MAX_CLEAN_BYTES: usize = 512 * 1024; // 512 KiB clean visible text cap
pub const MAX_JSONLD_BYTES: usize = 64 * 1024; // 64 KiB JSON-LD cap per page
pub const MAX_ARENA_NODES: usize = 16_384; // Fixed node upper bound

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub fn empty() -> Self {
        Self { start: 0, end: 0 }
    }

    pub fn is_empty(self) -> bool {
        self.end <= self.start
    }

    pub fn slice(self, buf: &str) -> &str {
        let s = self.start as usize;
        let e = self.end as usize;
        if s <= e && e <= buf.len() {
            &buf[s..e]
        } else {
            ""
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticTag {
    Heading(u8),
    Paragraph,
    ListItem,
    TableHeader,
    TableCell,
    Blockquote,
    Code,
    Link,
    Dfn,
    MainText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaNode {
    pub tag: SemanticTag,
    pub text_span: Span,
    pub href_span: Span,
    pub in_table_with_th: bool,
    pub in_list: bool,
}

/// Reusable fixed-cap per-worker scratchpad (zero per-page reallocations after warm-up).
#[derive(Debug)]
pub struct WorkerScratch {
    pub clean_buf: String,
    /// Full page visible-text assembly buffer, reused across pages.
    pub visible_buf: String,
    pub href_buf: String,
    /// Text accumulated inside hidden (`display:none`/`aria-hidden`) elements for
    /// prompt-injection analysis, reused across pages.
    pub hidden_buf: String,
    /// Current JSON-LD block accumulation buffer, reused across pages.
    pub jsonld_buf: String,
    pub nodes: Vec<ArenaNode>,
    pub jsonld_blocks: Vec<String>,
    pub jsonld_bytes: usize,
    pub hidden_suspicious_snippets: Vec<String>,
}

impl Default for WorkerScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerScratch {
    pub fn new() -> Self {
        Self {
            clean_buf: String::with_capacity(64 * 1024),
            visible_buf: String::with_capacity(64 * 1024),
            href_buf: String::with_capacity(8 * 1024),
            hidden_buf: String::with_capacity(16 * 1024),
            jsonld_buf: String::with_capacity(8 * 1024),
            nodes: Vec::with_capacity(512),
            jsonld_blocks: Vec::with_capacity(4),
            jsonld_bytes: 0,
            hidden_suspicious_snippets: Vec::new(),
        }
    }

    pub fn reset_for_next_page(&mut self) {
        self.clean_buf.clear();
        self.visible_buf.clear();
        self.href_buf.clear();
        self.hidden_buf.clear();
        self.jsonld_buf.clear();
        self.nodes.clear();
        self.jsonld_blocks.clear();
        self.jsonld_bytes = 0;
        self.hidden_suspicious_snippets.clear();
    }

    pub fn push_clean_text(&mut self, text: &str) -> Option<Span> {
        if text.is_empty() {
            return Some(Span::empty());
        }
        let start = self.clean_buf.len();
        if start.saturating_add(text.len()) > MAX_CLEAN_BYTES {
            return None;
        }
        self.clean_buf.push_str(text);
        let end = self.clean_buf.len();
        Some(Span {
            start: start as u32,
            end: end as u32,
        })
    }

    pub fn push_href(&mut self, href: &str) -> Span {
        if href.is_empty() || self.href_buf.len().saturating_add(href.len()) > MAX_CLEAN_BYTES {
            return Span::empty();
        }
        let start = self.href_buf.len();
        self.href_buf.push_str(href);
        let end = self.href_buf.len();
        Span {
            start: start as u32,
            end: end as u32,
        }
    }

    pub fn push_node(&mut self, node: ArenaNode) -> bool {
        if self.nodes.len() >= MAX_ARENA_NODES {
            return false;
        }
        self.nodes.push(node);
        true
    }
}
