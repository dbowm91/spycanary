#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::ops::ControlFlow;
use std::time::{Duration, Instant};
use tree_sitter::{Node, ParseOptions, Parser};

const MAX_INPUT: usize = 65_536;
const MAX_NODES: usize = 8192;
const MAX_DEPTH: usize = 64;
const MAX_BINDINGS: usize = 256;
const MAX_LEADS: usize = 16;
const ADDRESS_LIMIT: &str = "134217728";
const CPU_LIMIT: &str = "2";
const OUTPUT_LIMIT: &str = "16384";

#[derive(Clone, Copy)]
enum Module {
    Fs,
    Process,
    Undici,
}
#[derive(Clone, Copy)]
enum SourceKind {
    Environment,
    FileRead,
}
impl SourceKind {
    fn label(self) -> &'static str {
        match self {
            Self::Environment => "environment_read",
            Self::FileRead => "file_read_result",
        }
    }
}
#[derive(Clone, Copy)]
struct Source {
    kind: SourceKind,
    start: usize,
    end: usize,
}
#[derive(Clone, Copy)]
enum Value {
    Module(Module),
    Env,
    Read,
    Fetch,
    Plain,
    Source(Source),
}
struct Lead {
    source: Source,
    sink_start: usize,
    sink_end: usize,
}
#[derive(Clone, Copy)]
enum Stop {
    Unsupported,
    Limit,
    Parse,
    Unavailable,
}
impl Stop {
    fn label(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported_syntax",
            Self::Limit => "resource_limit",
            Self::Parse => "parse_error",
            Self::Unavailable => "containment_unavailable",
        }
    }
}
type Result<T> = std::result::Result<T, Stop>;

fn field<'a>(node: Node<'a>, key: &str) -> Result<Node<'a>> {
    node.child_by_field_name(key).ok_or(Stop::Unsupported)
}
fn named(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .collect()
}
fn exact_child(node: Node<'_>) -> Result<Node<'_>> {
    let children = named(node);
    if children.len() != 1 {
        return Err(Stop::Unsupported);
    }
    Ok(children[0])
}
fn text<'a>(node: Node<'_>, input: &'a str) -> Result<&'a str> {
    node.utf8_text(input.as_bytes()).map_err(|_| Stop::Parse)
}
fn ident<'a>(node: Node<'_>, input: &'a str) -> Result<&'a str> {
    let value = text(node, input)?;
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
    {
        return Err(Stop::Unsupported);
    }
    Ok(value)
}
fn literal<'a>(node: Node<'_>, input: &'a str) -> Result<&'a str> {
    if node.kind() != "string" {
        return Err(Stop::Unsupported);
    }
    let raw = text(node, input)?;
    let bytes = raw.as_bytes();
    if bytes.len() < 2
        || !matches!(bytes[0], b'\'' | b'"')
        || bytes[0] != bytes[bytes.len() - 1]
        || raw[1..raw.len() - 1].contains('\\')
    {
        return Err(Stop::Unsupported);
    }
    Ok(&raw[1..raw.len() - 1])
}
fn module(name: &str) -> Result<Module> {
    match name {
        "node:fs" => Ok(Module::Fs),
        "node:process" => Ok(Module::Process),
        "undici" => Ok(Module::Undici),
        _ => Err(Stop::Unsupported),
    }
}
fn member(base: Value, prop: &str, node: Node<'_>) -> Result<Value> {
    match (base, prop) {
        (Value::Module(Module::Fs), "readFileSync") => Ok(Value::Read),
        (Value::Module(Module::Process), "env") => Ok(Value::Env),
        (Value::Module(Module::Undici), "fetch") => Ok(Value::Fetch),
        (Value::Env, _) => Ok(Value::Source(Source {
            kind: SourceKind::Environment,
            start: node.start_byte(),
            end: node.end_byte(),
        })),
        _ => Err(Stop::Unsupported),
    }
}

struct Model<'a> {
    input: &'a str,
    bindings: BTreeMap<&'a str, Value>,
    leads: Vec<Lead>,
    steps: usize,
}
impl<'a> Model<'a> {
    fn bind(&mut self, name: &'a str, value: Value) -> Result<()> {
        if self.bindings.contains_key(name) {
            return Err(Stop::Unsupported);
        }
        if self.bindings.len() >= MAX_BINDINGS {
            return Err(Stop::Limit);
        }
        self.bindings.insert(name, value);
        Ok(())
    }
    fn import(&mut self, node: Node<'_>) -> Result<()> {
        let module = module(literal(field(node, "source")?, self.input)?)?;
        let children = named(node);
        if children.len() != 2
            || children[0].kind() != "import_clause"
            || children[1].kind() != "string"
        {
            return Err(Stop::Unsupported);
        }
        let clause = exact_child(children[0])?;
        match clause.kind() {
            "namespace_import" => {
                let name = ident(exact_child(clause)?, self.input)?;
                self.bind(name, Value::Module(module))
            }
            "named_imports" => {
                for spec in named(clause) {
                    if spec.kind() != "import_specifier" {
                        return Err(Stop::Unsupported);
                    }
                    let imported = field(spec, "name")?;
                    if imported.kind() != "identifier" {
                        return Err(Stop::Unsupported);
                    }
                    let imported_name = ident(imported, self.input)?;
                    let name = ident(
                        spec.child_by_field_name("alias").unwrap_or(imported),
                        self.input,
                    )?;
                    let value = member(Value::Module(module), imported_name, spec)?;
                    self.bind(name, value)?;
                }
                Ok(())
            }
            _ => Err(Stop::Unsupported),
        }
    }
    fn value(&mut self, node: Node<'_>, depth: usize) -> Result<Value> {
        self.steps += 1;
        if depth > MAX_DEPTH || self.steps > MAX_NODES {
            return Err(Stop::Limit);
        }
        match node.kind() {
            "identifier" => self
                .bindings
                .get(ident(node, self.input)?)
                .copied()
                .ok_or(Stop::Unsupported),
            "string" => {
                literal(node, self.input)?;
                Ok(Value::Plain)
            }
            "member_expression" | "subscript_expression" => {
                if node.child_by_field_name("optional_chain").is_some() {
                    return Err(Stop::Unsupported);
                }
                let base = self.value(field(node, "object")?, depth + 1)?;
                let prop = if node.kind() == "member_expression" {
                    ident(field(node, "property")?, self.input)?
                } else {
                    literal(field(node, "index")?, self.input)?
                };
                member(base, prop, node)
            }
            "call_expression" => {
                if node.child_by_field_name("optional_chain").is_some() {
                    return Err(Stop::Unsupported);
                }
                let function = self.value(field(node, "function")?, depth + 1)?;
                let args = field(node, "arguments")?;
                if args.kind() != "arguments" {
                    return Err(Stop::Unsupported);
                }
                let args = named(args);
                if !matches!(function, Value::Read) || !(1..=2).contains(&args.len()) {
                    return Err(Stop::Unsupported);
                }
                literal(args[0], self.input)?;
                if args.len() == 2 && !matches!(literal(args[1], self.input)?, "utf8" | "utf-8") {
                    return Err(Stop::Unsupported);
                }
                Ok(Value::Source(Source {
                    kind: SourceKind::FileRead,
                    start: node.start_byte(),
                    end: node.end_byte(),
                }))
            }
            _ => Err(Stop::Unsupported),
        }
    }
    fn declaration(&mut self, node: Node<'_>) -> Result<()> {
        if text(field(node, "kind")?, self.input)? != "const" {
            return Err(Stop::Unsupported);
        }
        let var = exact_child(node)?;
        if var.kind() != "variable_declarator" {
            return Err(Stop::Unsupported);
        }
        let name_node = field(var, "name")?;
        if name_node.kind() != "identifier" {
            return Err(Stop::Unsupported);
        }
        let name = ident(name_node, self.input)?;
        let value = self.value(field(var, "value")?, 0)?;
        self.bind(name, value)
    }
    fn sink(&mut self, node: Node<'_>) -> Result<()> {
        let call = exact_child(node)?;
        if call.kind() != "call_expression" || call.child_by_field_name("optional_chain").is_some()
        {
            return Err(Stop::Unsupported);
        }
        if !matches!(self.value(field(call, "function")?, 0)?, Value::Fetch) {
            return Err(Stop::Unsupported);
        }
        let args_node = field(call, "arguments")?;
        let args = named(args_node);
        if args_node.kind() != "arguments" || args.len() != 2 || args[1].kind() != "object" {
            return Err(Stop::Unsupported);
        }
        if !matches!(self.value(args[0], 0)?, Value::Plain) {
            return Err(Stop::Unsupported);
        }
        let mut method = false;
        let mut body = None;
        for pair in named(args[1]) {
            if pair.kind() != "pair" {
                return Err(Stop::Unsupported);
            }
            let key = field(pair, "key")?;
            let key = if key.kind() == "property_identifier" {
                ident(key, self.input)?
            } else {
                literal(key, self.input)?
            };
            let value = field(pair, "value")?;
            match key {
                "method" if !method => {
                    if !matches!(literal(value, self.input)?, "POST" | "PUT" | "PATCH") {
                        return Err(Stop::Unsupported);
                    }
                    method = true;
                }
                "body" if body.is_none() => body = Some(self.value(value, 0)?),
                _ => return Err(Stop::Unsupported),
            }
        }
        if !method {
            return Err(Stop::Unsupported);
        }
        match body {
            Some(Value::Source(source)) => {
                if self.leads.len() >= MAX_LEADS {
                    return Err(Stop::Limit);
                }
                self.leads.push(Lead {
                    source,
                    sink_start: call.start_byte(),
                    sink_end: call.end_byte(),
                });
                Ok(())
            }
            Some(Value::Plain) => Ok(()),
            _ => Err(Stop::Unsupported),
        }
    }
}
fn bounded_tree(root: Node<'_>) -> Result<()> {
    let mut stack = vec![(root, 1)];
    let mut nodes = 0;
    while let Some((node, depth)) = stack.pop() {
        nodes += 1;
        if depth > MAX_DEPTH
            || nodes > MAX_NODES
            || node.child_count() > MAX_NODES.saturating_sub(nodes + stack.len())
        {
            return Err(Stop::Limit);
        }
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor).map(|child| (child, depth + 1)));
    }
    Ok(())
}

fn analyze(input: &[u8]) -> Result<Vec<Lead>> {
    if input.len() > MAX_INPUT {
        return Err(Stop::Limit);
    }
    let input = std::str::from_utf8(input).map_err(|_| Stop::Parse)?;
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .map_err(|_| Stop::Unavailable)?;
    let start = Instant::now();
    let mut calls = 0usize;
    let mut progress = |_: &tree_sitter::ParseState| {
        calls += 1;
        if calls > 4096 || start.elapsed() > Duration::from_millis(100) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let tree = parser
        .parse_with_options(
            &mut |offset, _| input.as_bytes().get(offset..).unwrap_or_default(),
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .ok_or(Stop::Limit)?;
    let root = tree.root_node();
    bounded_tree(root)?;
    if root.kind() != "program" || root.has_error() {
        return Err(Stop::Parse);
    }
    let mut model = Model {
        input,
        bindings: BTreeMap::new(),
        leads: Vec::new(),
        steps: 0,
    };
    for node in named(root) {
        match node.kind() {
            "import_statement" => model.import(node)?,
            "lexical_declaration" => model.declaration(node)?,
            "expression_statement" => model.sink(node)?,
            _ => return Err(Stop::Unsupported),
        }
    }
    Ok(model.leads)
}
fn enforced_limits() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    let Ok(limits) = std::fs::read_to_string("/proc/self/limits") else {
        return false;
    };
    [
        ("Max address space", ADDRESS_LIMIT),
        ("Max cpu time", CPU_LIMIT),
        ("Max file size", OUTPUT_LIMIT),
        ("Max core file size", "0"),
    ]
    .into_iter()
    .all(|(name, expected)| {
        limits
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .is_some_and(|tail| {
                let mut fields = tail.split_ascii_whitespace();
                fields.next() == Some(expected) && fields.next() == Some(expected)
            })
    })
}
fn main() {
    let result = if std::env::args_os().len() != 1 || !enforced_limits() {
        Err(Stop::Unavailable)
    } else {
        let mut input = Vec::new();
        if io::stdin()
            .take((MAX_INPUT + 1) as u64)
            .read_to_end(&mut input)
            .is_err()
        {
            Err(Stop::Unavailable)
        } else {
            analyze(&input)
        }
    };
    match result {
        Err(stop) => println!("{{\"status\":\"{}\",\"leads\":[]}}", stop.label()),
        Ok(leads) => {
            let status = if leads.is_empty() {
                "no_lead_in_subset"
            } else {
                "candidate_flow"
            };
            print!("{{\"status\":\"{status}\",\"leads\":[");
            for (i, lead) in leads.iter().enumerate() {
                if i > 0 {
                    print!(",");
                }
                print!("{{\"source\":\"{}\",\"source_start\":{},\"source_end\":{},\"sink_start\":{},\"sink_end\":{}}}",
                    lead.source.kind.label(),lead.source.start,lead.source.end,lead.sink_start,lead.sink_end);
            }
            println!("]}}");
        }
    }
}
