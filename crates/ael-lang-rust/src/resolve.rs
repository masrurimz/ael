use super::*;
/// A Rust path can start with a local name (`env::args` after `use std::env`).
/// Only the original import identifies the package behind such a binding.
enum RustTargetMatch {
    External(Vec<String>),
    SelfOnly,
    None,
}

#[derive(Clone)]
pub(super) struct LocalBase {
    canonical: String,
    root: String,
    cross_crate: bool,
}

#[derive(Default)]
struct RustBases {
    local: Vec<LocalBase>,
    external: Vec<String>,
    incomplete: bool,
}

pub(super) struct RustResolveOutcome {
    pub(super) resolution: ImportResolution,
    pub(super) incomplete: bool,
}

impl RustBindingEntry {
    fn base_target(&self) -> &str {
        self.raw_target
            .strip_suffix("::*")
            .unwrap_or(&self.raw_target)
    }

    fn scope<'a>(&'a self, index: &'a Context<'a>) -> RustScope<'a> {
        RustScope::local(
            index,
            &self.from_file,
            &self.source_module,
            self.target_scope,
        )
    }

    fn resolve_bases(&self, index: &Context<'_>) -> Vec<LocalBase> {
        self.scope(index)
            .resolve_bases(self.base_target(), &self.source_module)
            .local
    }
}

#[derive(Clone, Copy)]
struct RustScope<'a> {
    index: &'a Context<'a>,
    from_file: &'a str,
    crate_root: &'a str,
    target: RustTargetScope,
    cross_crate: bool,
    test_scoped: bool,
}

impl<'a> RustScope<'a> {
    fn caller(index: &'a Context<'a>, span: &'a SymbolSpan) -> Self {
        let mut scope = Self::local(
            index,
            span.file.as_str(),
            span.module_path.as_str(),
            index.rust_effective_target_scope(span.file.as_str()),
        );
        scope.test_scoped = span.is_test();
        scope
    }

    fn local(
        index: &'a Context<'a>,
        from_file: &'a str,
        module: &'a str,
        target: RustTargetScope,
    ) -> Self {
        Self {
            index,
            from_file,
            crate_root: index.rust_root_for_file(from_file, module),
            target,
            cross_crate: false,
            test_scoped: false,
        }
    }

    /// Give a custom entry and its sibling modules one logical tree while keeping
    /// the identities used for symbol and routing-table lookups path-derived.
    fn logical_module(self, module: &'a str) -> Cow<'a, str> {
        let Some(prefix) = self.index.rust_custom_prefix(self.crate_root) else {
            return logical_rust_module(module, self.crate_root);
        };
        if module == self.crate_root
            || module
                .strip_prefix(self.crate_root)
                .is_some_and(|tail| tail.starts_with("::"))
        {
            return Cow::Borrowed(module);
        }
        match module.strip_prefix(prefix) {
            Some(tail) => Cow::Owned(format!("{}::{tail}", self.crate_root)),
            None => Cow::Borrowed(module),
        }
    }

    fn physical_module<'m>(self, module: &'m str) -> Cow<'m, str> {
        if let Some(prefix) = self.index.rust_custom_prefix(self.crate_root)
            && let Some(tail) = module
                .strip_prefix(self.crate_root)
                .and_then(|s| s.strip_prefix("::"))
        {
            return Cow::Owned(format!("{prefix}{tail}"));
        }
        Cow::Borrowed(module)
    }

    fn bindings(self, module: &str, name: &str) -> &'a [RustBindingEntry] {
        let routes = self.index.routing();
        routes
            .bindings
            .get(self.physical_module(module).as_ref())
            .and_then(|names| names.get(name))
            .map_or(&[], Vec::as_slice)
    }

    fn exported(self, entry: &RustBindingEntry) -> bool {
        entry.is_reexport && self.allows(entry.target_scope)
    }

    fn glob_targets(self, module: &str) -> impl Iterator<Item = (LocalBase, RustTargetScope)> + 'a {
        self.bindings(module, "*")
            .iter()
            .filter(move |e| self.exported(e))
            .flat_map(move |e| {
                e.resolve_bases(self.index)
                    .into_iter()
                    .map(|base| (base, e.target_scope))
            })
    }

    fn follow(self, root: &'a str, target: RustTargetScope, cross: bool) -> Self {
        Self {
            crate_root: root,
            target: if cross { RustTargetScope::Lib } else { target },
            cross_crate: self.cross_crate || cross,
            ..self
        }
    }

    fn resolve_bases(self, raw: &str, module: &str) -> RustBases {
        let mut bases = RustBases::default();
        self.resolve_raw_start(raw, module, 0, &mut BTreeSet::new(), &mut bases);
        bases
    }

    fn workspace_paths(self, first: &str, rest: &str, depth: usize, out: &mut RustBases) {
        let routes = self
            .index
            .rust_import(self.from_file, first, self.test_scoped);
        out.incomplete |= routes.incomplete;
        for root in routes.local {
            out.local.push(LocalBase {
                canonical: append_path(root, rest),
                root: root.to_owned(),
                cross_crate: true,
            });
        }
        // Only a direct extern-prelude lookup is evidence of an external dependency.
        if depth == 0
            && !matches!(
                first,
                "" | "crate" | "self" | "super" | "std" | "core" | "alloc"
            )
        {
            out.external
                .extend(routes.external.into_iter().map(str::to_owned));
        }
    }

    /// Resolve an initial raw Rust path (possibly prefixed with `::`, `crate::`, `self::`, `super::`,
    /// a local binding alias, a child submodule, or a workspace crate ident) into canonical
    /// `(canonical_path, crate_root, is_cross_crate)` targets.
    fn resolve_raw_start(
        self,
        raw: &str,
        source_module: &str,
        depth: usize,
        visited: &mut BTreeSet<(String, String)>,
        out: &mut RustBases,
    ) {
        if depth > MAX_REEXPORT_HOPS || raw.is_empty() {
            return;
        }
        if !visited.insert((source_module.to_string(), raw.to_string())) {
            return;
        }

        // Leading `::` in Rust 2021 starts in the extern crate prelude — never captured by local `mod`.
        if let Some(extern_path) = raw.strip_prefix("::") {
            let (first, rest) = extern_path.split_once("::").unwrap_or((extern_path, ""));

            self.workspace_paths(first, rest, depth, out);
            return;
        }

        let (first, rest) = raw.split_once("::").unwrap_or((raw, ""));
        let crate_root = self.crate_root;
        let logical_mod = self.logical_module(source_module);
        if matches!(first, "crate" | "self" | "super") {
            if let Some(canonical) = resolve_rust_path(raw, crate_root, logical_mod) {
                out.local.push(LocalBase {
                    canonical,
                    root: crate_root.to_string(),
                    cross_crate: false,
                });
            }
            return;
        }

        let logical_key = logical_mod.as_ref();

        // 1. Bare relative child module or local symbol inside `source_module` (e.g. `pub use
        //    batch::WriteBatch;` in `src/lib.rs` or `use writer::PersistMode;` in `src/journal/mod.rs`).
        if self.has_local(logical_key, first) {
            out.local.push(LocalBase {
                canonical: format!("{logical_key}::{raw}"),
                root: crate_root.to_string(),
                cross_crate: false,
            });
            return;
        }

        // 2. Local binding in `source_module` (including private `use crate::backend as b;` referenced
        //    by a sibling `pub use b::Secret;`).
        if first != "*" {
            let mut matched = false;
            for entry in self.bindings(logical_key, first) {
                if !self.allows(entry.target_scope) {
                    continue;
                }

                let entry_base = entry.base_target();
                if (entry_base == raw || entry_base == first)
                    && entry.source_module == source_module
                {
                    continue;
                }
                matched = true;
                let rewritten = append_path(entry_base, rest);
                entry.scope(self.index).resolve_raw_start(
                    &rewritten,
                    &entry.source_module,
                    depth + 1,
                    visited,
                    out,
                );
            }
            if matched {
                return;
            }
        }

        // 3. The extern prelude of the file that declared this binding.
        self.workspace_paths(first, rest, depth, out);
    }

    fn allows(self, target: RustTargetScope) -> bool {
        use RustTargetScope::*;
        if self.cross_crate
            || self.target == Lib
            || (self.target == Shared
                && self.index.routing().has_lib_root.contains(self.crate_root))
        {
            target != Bin
        } else {
            self.target == Shared || target != Lib
        }
    }

    fn matches_file(self, file: &str) -> bool {
        self.allows(self.index.rust_effective_target_scope(file))
    }

    fn collect_exports(
        self,
        logical_mod: &str,
        depth: usize,
        visited: &mut BTreeSet<String>,
        out: &mut BTreeSet<String>,
    ) {
        if depth > MAX_REEXPORT_HOPS || !visited.insert(logical_mod.to_string()) {
            return;
        }
        let owner = self.physical_module(logical_mod);
        if let Some(names) = self.index.routing().bindings.get(owner.as_ref()) {
            for (name, entries) in names {
                if name != "*" && entries.iter().any(|e| self.exported(e)) {
                    out.insert(name.clone());
                }
            }
        }
        for (base, target) in self.glob_targets(logical_mod) {
            if !self.cross_crate || base.root == self.crate_root {
                self.follow(&base.root, target, base.cross_crate)
                    .collect_exports(&base.canonical, depth + 1, visited, out);
            }
        }
    }

    fn root_files(self) -> &'static [&'static str] {
        if self.index.rust_custom_prefix(self.crate_root).is_some() {
            &[]
        } else if self.cross_crate || self.target == RustTargetScope::Lib {
            &["lib"]
        } else if self.target == RustTargetScope::Bin {
            &["main"]
        } else if self.index.routing().has_lib_root.contains(self.crate_root) {
            &["lib"]
        } else {
            &["lib", "main"]
        }
    }

    fn has_local(self, logical_mod: &str, name: &str) -> bool {
        let routes = self.index.routing();
        let root = self.crate_root;
        let child = format!("{logical_mod}::{name}");
        let child = self.physical_module(&child);
        let key = (
            self.physical_module(logical_mod).into_owned(),
            name.to_owned(),
        );
        routes.routing_modules.contains(child.as_ref())
            || routes
                .files_by_module
                .get(child.as_ref())
                .is_some_and(|files| files.iter().any(|f| self.matches_file(f)))
            || routes.inline_modules.contains(&key)
            || routes
                .routing_decls
                .get(&key)
                .is_some_and(|scopes| scopes.iter().any(|&s| self.allows(s)))
            || self.has_concrete_decl(&child)
            || (root != "crate"
                && logical_mod == root
                && self
                    .root_files()
                    .iter()
                    .any(|file| self.has_concrete_decl(&format!("{root}::{file}::{name}"))))
    }

    fn has_concrete_decl(self, canonical: &str) -> bool {
        self.index.files.resolve(canonical).any(|s| {
            s.canonical_name_eq(canonical) && !s.is_import() && self.matches_file(s.file.as_str())
        })
    }

    fn exports_or_declares(
        self,
        logical_mod: &str,
        name: &str,
        depth: usize,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        if depth > MAX_REEXPORT_HOPS || !visited.insert(logical_mod.to_string()) {
            return false;
        }

        self.has_local(logical_mod, name)
            || (name != "*"
                && self
                    .bindings(logical_mod, name)
                    .iter()
                    .any(|e| self.exported(e)))
            || self.glob_targets(logical_mod).any(|(base, target)| {
                self.follow(&base.root, target, base.cross_crate)
                    .exports_or_declares(&base.canonical, name, depth + 1, visited)
            })
    }
}

struct RustResolver<'a> {
    index: &'a Context<'a>,
    span: &'a SymbolSpan,
    visited: BTreeSet<(String, RustTargetScope, bool)>,
    results: BTreeMap<String, Option<ael_ast::ReexportHop>>,
}

impl RustResolver<'_> {
    fn resolve(
        &mut self,
        canonical: &str,
        scope: RustScope<'_>,
        is_trailing_glob: bool,
        depth: usize,
        first_hop: Option<ael_ast::ReexportHop>,
        barrels: &[String],
    ) {
        let index = self.index;
        let span = self.span;
        let RustScope {
            crate_root,
            cross_crate,
            ..
        } = scope;
        if depth > MAX_REEXPORT_HOPS {
            return;
        }
        if !self
            .visited
            .insert((canonical.to_string(), scope.target, cross_crate))
        {
            return;
        }

        let norm_canonical = scope.logical_module(canonical);
        // A named re-export shadows globs, even when it points outside the workspace.
        let mut prefix = crate_root;
        while let Some(tail) = norm_canonical
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix("::"))
            .filter(|s| !s.is_empty())
        {
            let (name, rest) = tail.split_once("::").unwrap_or((tail, ""));
            let owner = prefix;
            prefix = &norm_canonical[..owner.len() + 2 + name.len()];
            if scope.has_local(owner, name) {
                continue;
            }
            let named = scope.bindings(owner, name);
            let glob = name == "*" || !named.iter().any(|entry| scope.exported(entry));
            let entries = if glob {
                scope.bindings(owner, "*")
            } else {
                named
            };
            let mut matched = !glob;
            for entry in entries.iter().filter(|e| scope.exported(e)) {
                let targets = entry.resolve_bases(index);
                // A cross-crate facade owns the dependency even if it forwards a third crate.
                if cross_crate && !glob && targets.is_empty() {
                    self.emit_lib_fallback(crate_root, None);
                }
                for base in targets {
                    let LocalBase {
                        canonical: mut path,
                        root,
                        cross_crate: cross,
                    } = base;
                    if cross_crate && root != crate_root {
                        self.emit_lib_fallback(crate_root, None);
                        matched = true;
                        continue;
                    }
                    let target = if !glob && root == crate_root {
                        scope.target
                    } else {
                        entry.target_scope
                    };
                    let next = scope.follow(&root, target, cross);
                    if glob && !next.exports_or_declares(&path, name, 0, &mut BTreeSet::new()) {
                        continue;
                    }
                    matched = true;
                    let suffix = if glob { tail } else { rest };
                    if !suffix.is_empty() {
                        path.push_str("::");
                        path.push_str(suffix);
                    }
                    let file = &entry.from_file;
                    let hop = first_hop
                        .clone()
                        .or_else(|| Some(ael_ast::ReexportHop::new(file.clone(), entry.line)));
                    let mut via = barrels.to_vec();
                    if (owner != crate_root || cross_crate)
                        && file != span.file.as_str()
                        && index.files.contains_production(file)
                        && !via.contains(file)
                    {
                        via.push(file.clone());
                    }
                    self.resolve(&path, next, is_trailing_glob, depth + 1, hop, &via);
                }
            }
            if matched {
                return;
            }
        }

        // Consumer globs reach only unqualified uses that no local declaration or binding shadows.
        if is_trailing_glob
            && let Some(data) = index.file_data(&span.file)
            && !data.file_idents.is_empty()
        {
            let caller = RustScope::caller(index, span);
            let module = caller.logical_module(&span.module_path);
            let mut exports = BTreeSet::new();
            scope.collect_exports(&norm_canonical, 0, &mut BTreeSet::new(), &mut exports);
            for name in exports.intersection(&data.file_idents) {
                let bound = caller
                    .bindings(&module, name)
                    .iter()
                    .any(|e| caller.allows(e.target_scope));
                if !bound && !caller.has_local(&module, name) {
                    let path = format!("{norm_canonical}::{name}");
                    self.resolve(&path, scope, false, depth + 1, first_hop.clone(), barrels);
                }
            }
        }

        // No further re-export rewrite matched: resolve directly to defining module or symbol file.
        let final_match = scope.resolve_final_target(span, norm_canonical.as_ref());
        match final_match {
            RustTargetMatch::External(files) => {
                for file in files {
                    self.emit(file, first_hop.clone());
                }
                self.emit_barrels(barrels);
            }
            RustTargetMatch::SelfOnly => {}
            RustTargetMatch::None => {
                if cross_crate {
                    self.emit_lib_fallback(crate_root, first_hop.as_ref());
                } else if is_trailing_glob && norm_canonical.as_ref() != crate_root {
                    // Bare `use crate::sub::*;` where `sub` itself is an ignored barrel: keep barrels.
                    self.emit_barrels(barrels);
                }
            }
        }
    }

    // Prefer a diagnostic hop over a direct hit, breaking ties in file and line order.
    fn emit(&mut self, file: String, hop: Option<ael_ast::ReexportHop>) {
        let current = self.results.entry(file).or_default();
        if current.is_none() || (hop.is_some() && hop < *current) {
            *current = hop;
        }
    }

    fn emit_barrels(&mut self, barrels: &[String]) {
        for barrel in barrels {
            if barrel != self.span.file.as_str() {
                self.results.entry(barrel.clone()).or_default();
            }
        }
    }

    fn emit_lib_fallback(&mut self, crate_root: &str, via_reexport: Option<&ael_ast::ReexportHop>) {
        if let Some(file) = self.index.rust_crates().lib_files.get(crate_root)
            && file != self.span.file.as_str()
        {
            self.emit(file.clone(), via_reexport.cloned());
        }
    }
}

impl RustScope<'_> {
    fn resolve_final_target(self, origin: &SymbolSpan, resolved: &str) -> RustTargetMatch {
        let crate_root = self.crate_root;
        // A bare cross-crate import uses the same library fallback as an opaque item.
        if resolved == crate_root {
            return RustTargetMatch::None;
        }

        // A module containing another file wins over self. Symbol lookup instead
        // stops at the first self hit, even when another file declares the same name.
        fn prefixes<'a>(path: &'a str, stop: &'a str) -> impl Iterator<Item = &'a str> {
            std::iter::successors(Some(path), |p| {
                p.rsplit_once("::").map(|(parent, _)| parent)
            })
            .take_while(move |p| *p != stop && p.contains("::"))
        }
        for name in prefixes(resolved, crate_root) {
            let physical = self.physical_module(name);
            let Some(files) = self.index.routing().files_by_module.get(physical.as_ref()) else {
                continue;
            };
            let mut hits: Vec<_> = files
                .iter()
                .filter(|f| self.matches_file(f))
                .cloned()
                .collect();
            let own = hits.iter().any(|f| f == origin.file.as_str());
            hits.retain(|f| f != origin.file.as_str());
            if !hits.is_empty() {
                return RustTargetMatch::External(hits);
            }
            if own || physical == origin.module_path.as_str() {
                return RustTargetMatch::SelfOnly;
            }
        }
        let symbols = |path: &str, root: &str| {
            for name in prefixes(path, root) {
                let mut hits = BTreeSet::new();
                for span in self
                    .index
                    .files
                    .resolve(name)
                    .filter(|s| s.canonical_name_eq(name) && self.matches_file(&s.file))
                {
                    if span.file == origin.file {
                        return Some(RustTargetMatch::SelfOnly);
                    }
                    hits.insert(span.file.to_string());
                }
                if !hits.is_empty() {
                    return Some(RustTargetMatch::External(hits.into_iter().collect()));
                }
            }
            None
        };
        if let Some(hit) = symbols(resolved, crate_root) {
            return hit;
        }
        if crate_root != "crate"
            && let Some(rel) = resolved
                .strip_prefix(crate_root)
                .and_then(|s| s.strip_prefix("::"))
        {
            for file in self.root_files() {
                let root = format!("{crate_root}::{file}");
                if let Some(hit) = symbols(&format!("{root}::{rel}"), &root) {
                    return hit;
                }
            }
        }
        RustTargetMatch::None
    }
}

pub(super) fn resolve_request(
    index: &Context<'_>,
    span: &SymbolSpan,
    raw: &str,
) -> RustResolveOutcome {
    let trimmed = raw.trim();
    let is_trailing_glob = trimmed.ends_with("::*");
    let base_raw = trimmed.strip_suffix("::*").unwrap_or(trimmed);

    let caller = RustScope::caller(index, span);
    let mut resolver = RustResolver {
        index,
        span,
        visited: BTreeSet::new(),
        results: BTreeMap::new(),
    };
    let bases = caller.resolve_bases(base_raw, span.module_path.as_str());
    for base in bases.local {
        resolver.resolve(
            &base.canonical,
            caller.follow(&base.root, caller.target, base.cross_crate),
            is_trailing_glob,
            0,
            None,
            &[],
        );
    }

    let mut resolution = ImportResolution::default();
    for (file, hop) in resolver.results {
        resolution.add(ImportDestination::File(file), hop);
    }
    for package in bases.external {
        let external = core::ExternalImport::new(ID, package, |import, declared| {
            import
                .specifier()
                .split(['-', '_'])
                .eq(declared.split(['-', '_']))
        });
        resolution.add(ImportDestination::External(external), None);
    }
    RustResolveOutcome {
        resolution,
        incomplete: bases.incomplete,
    }
}

pub(super) fn is_local_name(index: &Context<'_>, span: &SymbolSpan, path: &str) -> bool {
    let (root, member) = path.split_once("::").unwrap_or((path, ""));
    if root.is_empty() {
        return false; // Leading :: selects the extern prelude.
    }

    for other in index
        .files
        .file_spans(span.file.as_str())
        .iter()
        .filter(|s| s.is_import())
        .filter(|s| s.module_path == span.module_path.as_str())
    {
        match other.import_binding().and_then(|b| b.local_name.as_deref()) {
            Some("*") if member.is_empty() => {
                // Check a bare alias such as `use Mode as M` against each in-scope glob.
                let base = other.name.trim_end_matches('*');
                let qualified = format!("{base}{root}");
                if !resolve_request(index, span, &qualified)
                    .resolution
                    .files
                    .is_empty()
                {
                    return true;
                }
            }
            Some(name) if name == root && other.name != path => return true,
            _ => {}
        }
    }
    !member.is_empty() && has_verification_module_member(index, span, root, member)
}

/// A module excluded from production indexing can still supply an indexed callable.
fn has_verification_module_member(
    index: &Context<'_>,
    span: &SymbolSpan,
    root: &str,
    member: &str,
) -> bool {
    let file = Path::new(span.file.as_str());
    let dir = match file.file_stem().and_then(|s| s.to_str()) {
        Some("main" | "lib" | "mod") => file.parent().unwrap().to_path_buf(),
        _ => file.with_extension(""),
    };
    let module = dir.join(root);
    [module.with_extension("rs"), module.join("mod.rs")]
        .iter()
        .any(|path| {
            index
                .files
                .file_verification_spans(&path.to_string_lossy())
                .iter()
                .any(|s| s.name == member)
        })
}
