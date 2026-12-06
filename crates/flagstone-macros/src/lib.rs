//! The macros for Flagstone's permissions. Use them through the `flagstone` crate, where
//! `flagstone::permissions` documents them: `#[derive(Resource)]`, `#[permission]` and
//! `#[requires]`.

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as Tokens};
use quote::{quote, quote_spanned};
use syn::meta::ParseNestedMeta;
use syn::spanned::Spanned;
use syn::{
    Data, DeriveInput, Error, Expr, ExprLit, Fields, FnArg, ItemFn, ItemStruct, Lit, LitStr,
    Member, Pat, Result, parse_macro_input,
};

/// A key or a type, as an attribute names it: a string, or a path to a type that implements
/// `Asset` (for a type) or `Permission` (for a permission), so that a misspelling doesn't compile.
enum Named {
    Text(LitStr),
    Path(syn::Path),
}

impl Named {
    fn parse(expr: Expr) -> Result<Named> {
        match expr {
            Expr::Lit(ExprLit {
                lit: Lit::Str(s), ..
            }) => Ok(Named::Text(s)),
            Expr::Path(p) if p.qself.is_none() => Ok(Named::Path(p.path)),
            other => Err(Error::new(
                other.span(),
                "expected a string, or the path to a type",
            )),
        }
    }

    /// As a resource type's name.
    fn as_type(&self, root: &Tokens) -> Tokens {
        match self {
            Named::Text(s) => quote!(#s),
            Named::Path(p) => quote!(<#p as #root::permissions::Asset>::TYPE),
        }
    }

    /// As a permission, for anything taking `impl PermissionId`.
    fn as_permission(&self) -> Tokens {
        match self {
            Named::Text(s) => quote!(#s),
            Named::Path(p) => quote!(#p),
        }
    }
}

/// The path to the flagstone crate in the code being expanded: `crate = "..."` if given, else
/// whatever the application's Cargo.toml calls it, which may be a rename such as
/// `auth = { package = "flagstone" }`.
fn root(over: Option<syn::Path>) -> Tokens {
    use proc_macro_crate::{FoundCrate, crate_name};
    if let Some(path) = over {
        return quote!(#path);
    }
    match crate_name("flagstone") {
        Ok(FoundCrate::Name(name)) => {
            let ident = syn::Ident::new(&name, Span::call_site());
            quote!(::#ident)
        }
        // Flagstone's own tests and examples, which are crates of their own that call it
        // `flagstone`; or a re-export Cargo.toml doesn't show, which `crate = "..."` is for.
        Ok(FoundCrate::Itself) | Err(_) => quote!(::flagstone),
    }
}

/// `crate = "path::to::flagstone"`.
fn crate_path(meta: &ParseNestedMeta) -> Result<syn::Path> {
    string(meta)?.parse()
}

fn valid_type(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.')
}

fn valid_permission(id: &str) -> bool {
    id.len() <= 100
        && id.split('.').count() >= 2
        && id.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        })
}

fn string(meta: &ParseNestedMeta) -> Result<LitStr> {
    meta.value()?.parse()
}

fn expr(meta: &ParseNestedMeta) -> Result<Expr> {
    meta.value()?.parse()
}

fn flag(meta: &ParseNestedMeta) -> Result<bool> {
    if meta.input.peek(syn::Token![=]) {
        let b: syn::LitBool = meta.value()?.parse()?;
        Ok(b.value)
    } else {
        Ok(true)
    }
}

// #[derive(Resource)] ---------------------------------------------------------------------------

/// Implements `Resource` and `Asset` for a struct, from `#[asset(...)]`:
///
/// ```ignore
/// #[derive(Resource)]
/// #[asset(type = "environment")]
/// struct Environment {
///     #[asset(tenant)]
///     org: String,
///     #[asset(id)]
///     id: Uuid,
///     #[asset(parent = Project)]
///     project: Uuid,
///     #[asset(owner)]
///     created_by: Option<Uuid>,
/// }
/// ```
///
/// On the struct: `type` (required), `tenant = "..."` for a single-tenant app in place of a
/// tenant field, `view = SomePermission`, `label_key = "..."`, and `crate = "path::to::flagstone"`
/// when Flagstone is reached through a re-export. On fields: `id` and `tenant` (one each),
/// `parent = Type` or `parent = "type"`, and `owner`.
#[proc_macro_derive(Resource, attributes(asset))]
pub fn derive_resource(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    resource(input)
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

fn resource(input: DeriveInput) -> Result<Tokens> {
    let name = &input.ident;
    let Data::Struct(data) = &input.data else {
        return Err(Error::new(
            name.span(),
            "#[derive(Resource)] is for structs",
        ));
    };

    let mut kind: Option<LitStr> = None;
    let mut fixed_tenant: Option<LitStr> = None;
    let mut view: Option<Named> = None;
    let mut label: Option<LitStr> = None;
    let mut over: Option<syn::Path> = None;
    for attr in input.attrs.iter().filter(|a| a.path().is_ident("asset")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("crate") {
                over = Some(crate_path(&meta)?);
            } else if meta.path.is_ident("type") {
                let s = string(&meta)?;
                if !valid_type(&s.value()) {
                    return Err(Error::new(
                        s.span(),
                        "a resource type is 1-64 of a-z, 0-9, _ and .",
                    ));
                }
                if s.value() == "tenant" {
                    return Err(Error::new(s.span(), "tenant is built in"));
                }
                kind = Some(s);
            } else if meta.path.is_ident("tenant") {
                fixed_tenant = Some(string(&meta)?);
            } else if meta.path.is_ident("view") {
                view = Some(Named::parse(expr(&meta)?)?);
            } else if meta.path.is_ident("label_key") {
                label = Some(string(&meta)?);
            } else {
                return Err(meta.error(
                    "expected type, tenant, view, label_key or crate here; id, parent and owner go on fields",
                ));
            }
            Ok(())
        })?;
    }
    let Some(kind) = kind else {
        return Err(Error::new(
            name.span(),
            "add #[asset(type = \"...\")]: the resource type",
        ));
    };
    let root = root(over);

    let mut id: Option<Member> = None;
    let mut tenant_field: Option<Member> = None;
    let mut parent: Option<(Member, Named)> = None;
    let mut owner: Option<Member> = None;
    let fields: Vec<_> = match &data.fields {
        Fields::Named(f) => f.named.iter().collect(),
        Fields::Unnamed(f) => f.unnamed.iter().collect(),
        Fields::Unit => vec![],
    };
    for (i, field) in fields.into_iter().enumerate() {
        let member = match &field.ident {
            Some(ident) => Member::Named(ident.clone()),
            None => Member::Unnamed(i.into()),
        };
        for attr in field.attrs.iter().filter(|a| a.path().is_ident("asset")) {
            attr.parse_nested_meta(|meta| {
                let once = |slot: &Option<Member>, what: &str| match slot {
                    Some(_) => Err(meta.error(format!("only one field can be the {what}"))),
                    None => Ok(()),
                };
                if meta.path.is_ident("id") {
                    once(&id, "id")?;
                    id = Some(member.clone());
                } else if meta.path.is_ident("tenant") {
                    once(&tenant_field, "tenant")?;
                    tenant_field = Some(member.clone());
                } else if meta.path.is_ident("parent") {
                    if parent.is_some() {
                        return Err(meta.error("a resource has at most one parent"));
                    }
                    let named = Named::parse(expr(&meta)?)?;
                    if let Named::Text(s) = &named
                        && !valid_type(&s.value())
                    {
                        return Err(Error::new(s.span(), "that isn't a resource type"));
                    }
                    parent = Some((member.clone(), named));
                } else if meta.path.is_ident("owner") {
                    once(&owner, "owner")?;
                    owner = Some(member.clone());
                } else {
                    return Err(meta.error("expected id, tenant, parent or owner"));
                }
                Ok(())
            })?;
        }
    }
    let Some(id) = id else {
        return Err(Error::new(
            name.span(),
            "mark the field that holds its id with #[asset(id)]",
        ));
    };
    let tenant = match (&tenant_field, &fixed_tenant) {
        (Some(field), None) => quote! {
            #root::permissions::AssetKey::asset_key(&self.#field).unwrap_or_default()
        },
        (None, Some(fixed)) => quote!(::std::string::String::from(#fixed)),
        (Some(_), Some(fixed)) => {
            return Err(Error::new(
                fixed.span(),
                "the tenant is either a field or #[asset(tenant = \"...\")], not both",
            ));
        }
        (None, None) => {
            return Err(Error::new(
                name.span(),
                "mark the field that holds its tenant with #[asset(tenant)], or give a fixed one with #[asset(tenant = \"...\")]",
            ));
        }
    };

    let parent_fn = parent.map(|(field, kind)| {
        let kind = kind.as_type(&root);
        quote! {
            fn parent(&self) -> ::std::option::Option<#root::permissions::ResourceRef> {
                #root::permissions::AssetKey::asset_key(&self.#field).map(|id| {
                    #root::permissions::ResourceRef::new(#tenant, #kind, id)
                })
            }
        }
    });
    let owner_fn = owner.map(|field| {
        quote! {
            fn owner(&self) -> ::std::option::Option<#root::permissions::__private::Uuid> {
                #root::permissions::AssetOwner::asset_owner(&self.#field)
            }
        }
    });
    let view = view.map(|v| {
        let v = v.as_permission();
        quote!(.view(#v))
    });
    let label = label.map(|l| quote!(.label_key(#l)));
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    Ok(quote! {
        impl #impl_generics #root::permissions::Resource for #name #ty_generics #where_clause {
            fn reference(&self) -> #root::permissions::ResourceRef {
                #root::permissions::ResourceRef::new(
                    #tenant,
                    <Self as #root::permissions::Asset>::TYPE,
                    #root::permissions::AssetKey::asset_key(&self.#id).unwrap_or_default(),
                )
            }
            #parent_fn
            #owner_fn
        }

        impl #impl_generics #root::permissions::Asset for #name #ty_generics #where_clause {
            const TYPE: &'static str = #kind;
            fn resource_type() -> #root::permissions::ResourceType {
                #root::permissions::ResourceType::new(#kind) #view #label
            }
        }
    })
}

// #[permission] ---------------------------------------------------------------------------------

/// Declares a permission as a unit struct, which then stands for it wherever one is named:
///
/// ```ignore
/// #[permission(
///     name = "environment.deploy",
///     resource = Environment,
///     inherit_from = [Project],
///     delegated_by = ManageAccess,
/// )]
/// pub struct Deploy;
/// ```
///
/// `name` and `resource` are required. Optional: `inherit_from = [...]`, `owner_implies`,
/// `admin_implies = false`, `delegated_by`, `label_key`, `description_key` and `description`.
/// Types and permissions can be paths (checked by the compiler) or strings. `crate = "..."` as
/// for `#[derive(Resource)]`.
#[proc_macro_attribute]
pub fn permission(attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemStruct);
    let mut args = PermissionArgs::default();
    let parser = syn::meta::parser(|meta| args.parse(meta));
    let parsed = syn::parse::Parser::parse(parser, attr);
    keep_on_error(
        parsed.and_then(|()| permission_impl(args, item.clone())),
        quote!(#item),
    )
}

/// The expansion, or the item as written with the error beside it, so that one mistake doesn't
/// bring a pile of others (unused imports, a missing type) with it.
fn keep_on_error(expanded: Result<Tokens>, item: Tokens) -> TokenStream {
    match expanded {
        Ok(tokens) => tokens.into(),
        Err(e) => {
            let e = e.into_compile_error();
            quote!(#e #item).into()
        }
    }
}

#[derive(Default)]
struct PermissionArgs {
    name: Option<LitStr>,
    resource: Option<Named>,
    inherit_from: Vec<Named>,
    owner_implies: Option<bool>,
    admin_implies: Option<bool>,
    delegated_by: Option<Named>,
    label_key: Option<LitStr>,
    description_key: Option<LitStr>,
    description: Option<LitStr>,
    root: Option<syn::Path>,
}

impl PermissionArgs {
    fn parse(&mut self, meta: ParseNestedMeta) -> Result<()> {
        if meta.path.is_ident("crate") {
            self.root = Some(crate_path(&meta)?);
        } else if meta.path.is_ident("name") {
            let s = string(&meta)?;
            if !valid_permission(&s.value()) {
                return Err(Error::new(
                    s.span(),
                    "use a namespaced id such as \"document.edit\": a-z, 0-9 and _, joined by dots",
                ));
            }
            self.name = Some(s);
        } else if meta.path.is_ident("resource") {
            self.resource = Some(Named::parse(expr(&meta)?)?);
        } else if meta.path.is_ident("inherit_from") {
            let Expr::Array(list) = expr(&meta)? else {
                return Err(meta.error("inherit_from takes a list: inherit_from = [Project]"));
            };
            for e in list.elems {
                self.inherit_from.push(Named::parse(e)?);
            }
        } else if meta.path.is_ident("owner_implies") {
            self.owner_implies = Some(flag(&meta)?);
        } else if meta.path.is_ident("admin_implies") {
            self.admin_implies = Some(flag(&meta)?);
        } else if meta.path.is_ident("delegated_by") {
            self.delegated_by = Some(Named::parse(expr(&meta)?)?);
        } else if meta.path.is_ident("label_key") {
            self.label_key = Some(string(&meta)?);
        } else if meta.path.is_ident("description_key") {
            self.description_key = Some(string(&meta)?);
        } else if meta.path.is_ident("description") {
            self.description = Some(string(&meta)?);
        } else {
            return Err(meta.error(
                "expected name, resource, inherit_from, owner_implies, admin_implies, delegated_by, label_key, description_key, description or crate",
            ));
        }
        Ok(())
    }
}

fn permission_impl(args: PermissionArgs, item: ItemStruct) -> Result<Tokens> {
    let ident = &item.ident;
    if !matches!(item.fields, Fields::Unit) || !item.generics.params.is_empty() {
        return Err(Error::new(
            ident.span(),
            "#[permission] goes on a unit struct, such as `pub struct Deploy;`",
        ));
    }
    let Some(name) = args.name else {
        return Err(Error::new(
            Span::call_site(),
            "#[permission] needs name = \"...\"",
        ));
    };
    let Some(resource) = args.resource else {
        return Err(Error::new(
            Span::call_site(),
            "#[permission] needs resource = SomeType, or resource = \"type\"",
        ));
    };
    let root = root(args.root);
    let resource = resource.as_type(&root);
    let inherit = args.inherit_from.iter().map(|t| t.as_type(&root));
    let inherit = (!args.inherit_from.is_empty()).then(|| quote!(.inherit_from([#(#inherit),*])));
    let owner = args.owner_implies.map(|b| quote!(.owner_implies(#b)));
    let admin = args.admin_implies.map(|b| quote!(.admin_implies(#b)));
    let delegated = args.delegated_by.map(|d| {
        let d = d.as_permission();
        quote!(.delegated_by(#d))
    });
    let label = args.label_key.map(|k| quote!(.label_key(#k)));
    let description_key = args.description_key.map(|k| quote!(.description_key(#k)));
    let description = args.description.map(|d| quote!(.description(#d)));
    Ok(quote! {
        #item

        impl #root::permissions::Permission for #ident {
            const ID: &'static str = #name;
            fn definition() -> #root::permissions::PermissionDef {
                #root::permissions::PermissionDef::new(#name, #resource)
                    #inherit #owner #admin #delegated #label #description_key #description
            }
        }
    })
}

// #[requires] -----------------------------------------------------------------------------------

/// Checks a permission before the function's body runs:
///
/// ```ignore
/// #[requires(permission = DeployProtected, principal = actor, resource = env, authorizer = tx)]
/// async fn deploy(tx: &mut Tx, actor: &Principal, env: &Environment) -> Result<(), AppError> {
///     // Only reached when `actor` may deploy to `env`.
/// }
/// ```
///
/// `permission` is a permission, `all(A, B)` or `any(A, B)`. The other three name the function's
/// own arguments (or `self.field`): `authorizer` is a `Flagstone` or a `Tx`. `crate = "..."` as
/// for `#[derive(Resource)]`. The function must be
/// async and return a `Result` whose error converts from `flagstone::ApiError`, as the check's
/// error is returned with `?`.
#[proc_macro_attribute]
pub fn requires(attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemFn);
    let mut args = RequiresArgs::default();
    let parser = syn::meta::parser(|meta| args.parse(meta));
    let parsed = syn::parse::Parser::parse(parser, attr);
    keep_on_error(
        parsed.and_then(|()| requires_impl(args, item.clone())),
        // Its arguments may be there only for the check that didn't happen.
        quote!(#[allow(unused)] #item),
    )
}

#[derive(Default)]
struct RequiresArgs {
    permission: Option<(Combine, Vec<Named>, Span)>,
    principal: Option<Expr>,
    resource: Option<Expr>,
    authorizer: Option<Expr>,
    root: Option<syn::Path>,
}

#[derive(Clone, Copy, PartialEq)]
enum Combine {
    All,
    Any,
}

impl RequiresArgs {
    fn parse(&mut self, meta: ParseNestedMeta) -> Result<()> {
        if meta.path.is_ident("crate") {
            self.root = Some(crate_path(&meta)?);
        } else if meta.path.is_ident("permission") {
            let e = expr(&meta)?;
            let span = e.span();
            let parsed = match e {
                Expr::Call(call) => {
                    let combine = match &*call.func {
                        Expr::Path(p) if p.path.is_ident("all") => Combine::All,
                        Expr::Path(p) if p.path.is_ident("any") => Combine::Any,
                        other => {
                            return Err(Error::new(
                                other.span(),
                                "expected a permission, all(A, B) or any(A, B)",
                            ));
                        }
                    };
                    let list = call
                        .args
                        .into_iter()
                        .map(Named::parse)
                        .collect::<Result<Vec<_>>>()?;
                    if list.is_empty() {
                        return Err(Error::new(span, "name at least one permission"));
                    }
                    (combine, list, span)
                }
                Expr::Array(list) => {
                    return Err(Error::new(
                        list.span(),
                        "for several permissions, say how they combine: all(A, B) or any(A, B)",
                    ));
                }
                other => (Combine::All, vec![Named::parse(other)?], span),
            };
            self.permission = Some(parsed);
        } else if meta.path.is_ident("principal") {
            self.principal = Some(expr(&meta)?);
        } else if meta.path.is_ident("resource") {
            self.resource = Some(expr(&meta)?);
        } else if meta.path.is_ident("authorizer") {
            self.authorizer = Some(expr(&meta)?);
        } else {
            return Err(meta.error(
                "expected permission, principal, resource, authorizer or crate (a list of several permissions is all(A, B) or any(A, B))",
            ));
        }
        Ok(())
    }
}

/// Every name a function's arguments bind, including inside patterns such as `State(fs)`.
fn bound_names(f: &ItemFn) -> Vec<String> {
    fn walk(pat: &Pat, out: &mut Vec<String>) {
        match pat {
            Pat::Ident(p) => {
                out.push(p.ident.to_string());
                if let Some((_, sub)) = &p.subpat {
                    walk(sub, out);
                }
            }
            Pat::Reference(p) => walk(&p.pat, out),
            Pat::Paren(p) => walk(&p.pat, out),
            Pat::Tuple(p) => p.elems.iter().for_each(|e| walk(e, out)),
            Pat::TupleStruct(p) => p.elems.iter().for_each(|e| walk(e, out)),
            Pat::Struct(p) => p.fields.iter().for_each(|f| walk(&f.pat, out)),
            Pat::Slice(p) => p.elems.iter().for_each(|e| walk(e, out)),
            Pat::Type(p) => walk(&p.pat, out),
            _ => {}
        }
    }
    let mut out = vec![];
    for arg in &f.sig.inputs {
        match arg {
            FnArg::Receiver(_) => out.push("self".into()),
            FnArg::Typed(t) => walk(&t.pat, &mut out),
        }
    }
    out
}

/// Makes sure an argument the attribute names is one of the function's, when it's a plain name
/// or `self.field`.
fn check_argument(e: &Expr, what: &str, names: &[String]) -> Result<()> {
    let root = match e {
        Expr::Path(p) if p.qself.is_none() => p.path.get_ident().cloned(),
        Expr::Field(f) => match &*f.base {
            Expr::Path(p) => p.path.get_ident().cloned(),
            _ => None,
        },
        _ => None,
    };
    let Some(root) = root else {
        return Err(Error::new(
            e.span(),
            format!("{what} should name one of the function's arguments, or self.field"),
        ));
    };
    if names.iter().any(|n| root == n) {
        Ok(())
    } else {
        Err(Error::new(
            root.span(),
            format!("`{root}` isn't an argument of this function"),
        ))
    }
}

fn requires_impl(args: RequiresArgs, mut f: ItemFn) -> Result<Tokens> {
    if f.sig.asyncness.is_none() {
        return Err(Error::new(
            f.sig.fn_token.span(),
            "#[requires] goes on an async fn: the check is async",
        ));
    }
    let missing =
        |what: &str| Error::new(Span::call_site(), format!("#[requires] needs {what} = ..."));
    let (combine, permissions, perm_span) = args.permission.ok_or_else(|| missing("permission"))?;
    let principal = args.principal.ok_or_else(|| missing("principal"))?;
    let resource = args.resource.ok_or_else(|| missing("resource"))?;
    let authorizer = args.authorizer.ok_or_else(|| missing("authorizer"))?;
    let root = root(args.root);
    let names = bound_names(&f);
    check_argument(&principal, "principal", &names)?;
    check_argument(&resource, "resource", &names)?;
    check_argument(&authorizer, "authorizer", &names)?;

    let ids: Vec<Tokens> = permissions
        .iter()
        .map(|p| {
            let p = p.as_permission();
            quote_spanned!(perm_span=> #root::permissions::__private::id(&#p))
        })
        .collect();
    let (all, any) = match combine {
        Combine::All => (ids, vec![]),
        Combine::Any => (vec![], ids),
    };
    let check = quote_spanned! {authorizer.span()=>
        {
            #[allow(unused_imports)]
            use #root::permissions::__private::{
                CheckThroughFlagstone as _, CheckThroughTx as _,
            };
            #authorizer
                .__flagstone_require(&#principal, &[#(#all),*], &[#(#any),*], &#resource)
                .await?;
        }
    };
    let body = &f.block;
    f.block = syn::parse_quote!({
        #check
        #body
    });
    Ok(quote!(#f))
}
