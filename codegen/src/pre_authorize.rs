//! The `#[pre_authorize]` macro for expression-based method security.
//!
//! # Spring Security Equivalent
//! `@PreAuthorize("...")`

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{
    parse_macro_input, Expr, ExprLit, FnArg, GenericArgument, ItemFn, Lit, Pat, PathArguments,
    ReturnType, Token, Type,
};

use crate::helpers::{core_crate_path, find_user_param, missing_user_param_error};

/// Parsed arguments for #[pre_authorize(...)]
pub enum PreAuthorizeCheck {
    /// #[pre_authorize(authenticated)]
    Authenticated,
    /// #[pre_authorize(role = "ADMIN")] or #[pre_authorize(roles = ["ADMIN", "USER"])]
    Roles(Vec<String>),
    /// #[pre_authorize(authority = "read")] or #[pre_authorize(authorities = ["read", "write"])]
    Authorities(Vec<String>),
    /// #[pre_authorize("hasRole('ADMIN') OR hasAuthority('write')")]
    Expression(syn::LitStr),
}

pub struct PreAuthorizeArgs {
    pub check: PreAuthorizeCheck,
}

impl Parse for PreAuthorizeArgs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        // Check for string literal (expression syntax)
        if input.peek(syn::LitStr) {
            let lit: syn::LitStr = input.parse()?;
            return Ok(PreAuthorizeArgs {
                check: PreAuthorizeCheck::Expression(lit),
            });
        }

        // Check for bare "authenticated" identifier
        if input.peek(syn::Ident) {
            let ident: syn::Ident = input.parse()?;

            if ident == "authenticated" {
                return Ok(PreAuthorizeArgs {
                    check: PreAuthorizeCheck::Authenticated,
                });
            }

            // Check for key = value syntax
            if input.peek(Token![=]) {
                input.parse::<Token![=]>()?;

                match ident.to_string().as_str() {
                    "role" | "roles" => {
                        let roles = parse_string_or_array(input)?;
                        return Ok(PreAuthorizeArgs {
                            check: PreAuthorizeCheck::Roles(roles),
                        });
                    }
                    "authority" | "authorities" => {
                        let authorities = parse_string_or_array(input)?;
                        return Ok(PreAuthorizeArgs {
                            check: PreAuthorizeCheck::Authorities(authorities),
                        });
                    }
                    _ => {
                        return Err(syn::Error::new_spanned(
                            ident,
                            "expected 'authenticated', 'role', 'roles', 'authority', or 'authorities'",
                        ));
                    }
                }
            }

            return Err(syn::Error::new_spanned(
                ident,
                "expected 'authenticated' or 'key = value' syntax",
            ));
        }

        Err(syn::Error::new(
            input.span(),
            r#"expected one of: "expression", authenticated, role = "...", authority = "...""#,
        ))
    }
}

/// Parses either a single string "value" or an array ["a", "b"]
fn parse_string_or_array(input: ParseStream) -> syn::Result<Vec<String>> {
    if input.peek(syn::token::Bracket) {
        // Array syntax: ["a", "b"]
        let content;
        syn::bracketed!(content in input);
        let args: Punctuated<Expr, Token![,]> = Punctuated::parse_terminated(&content)?;

        let mut values = Vec::new();
        for arg in args {
            if let Expr::Lit(ExprLit {
                lit: Lit::Str(lit_str),
                ..
            }) = arg
            {
                values.push(lit_str.value());
            } else {
                return Err(syn::Error::new_spanned(arg, "expected string literal"));
            }
        }
        Ok(values)
    } else {
        // Single string: "value"
        let lit: syn::LitStr = input.parse()?;
        Ok(vec![lit.value()])
    }
}

// =============================================================================
// Parameter Extraction - handles extracting values from Path, Query, Json, etc.
// =============================================================================

/// Information about a handler parameter that can be referenced in expressions
#[derive(Debug, Clone)]
#[allow(dead_code)] // inner_type and tuple_index reserved for future tuple support
struct HandlerParam {
    /// The parameter name (e.g., "tenant_id")
    name: String,
    /// The extractor type (e.g., "Path", "Query", "Json")
    extractor_type: String,
    /// The inner type as a string (e.g., "i64", "(i64, String)")
    inner_type: String,
    /// For tuple extractors, the position of this param (0-indexed)
    tuple_index: Option<usize>,
    /// The full parameter identifier
    ident: proc_macro2::Ident,
}

/// Extracts information about handler parameters that can be referenced
fn extract_handler_params(item_fn: &ItemFn) -> Vec<HandlerParam> {
    let mut params = Vec::new();

    for arg in &item_fn.sig.inputs {
        if let FnArg::Typed(pat_type) = arg {
            // Get the parameter name
            let param_name = if let Pat::Ident(pat_ident) = pat_type.pat.as_ref() {
                pat_ident.ident.to_string()
            } else {
                continue;
            };

            let param_ident = if let Pat::Ident(pat_ident) = pat_type.pat.as_ref() {
                pat_ident.ident.clone()
            } else {
                continue;
            };

            // Check if this is an extractor type (Path, Query, Json, etc.)
            if let Type::Path(type_path) = pat_type.ty.as_ref() {
                if let Some(segment) = type_path.path.segments.last() {
                    let type_name = segment.ident.to_string();

                    // Check for supported extractor types
                    if matches!(type_name.as_str(), "Path" | "Query" | "Json" | "Form") {
                        // Extract the inner type
                        if let PathArguments::AngleBracketed(args) = &segment.arguments {
                            if let Some(GenericArgument::Type(inner_ty)) = args.args.first() {
                                let inner_type_str = quote::quote!(#inner_ty).to_string();

                                // Check if it's a tuple type
                                if let Type::Tuple(tuple) = inner_ty {
                                    // For tuples, we can't automatically map param names
                                    // The user would need to use index syntax or we match by name
                                    // For now, store the whole tuple info
                                    params.push(HandlerParam {
                                        name: param_name,
                                        extractor_type: type_name,
                                        inner_type: inner_type_str,
                                        tuple_index: None,
                                        ident: param_ident,
                                    });

                                    // Note: For tuple support, we'd need additional syntax
                                    // like #path.0 or explicit naming in the Path<...>
                                    let _ = tuple; // Acknowledge we see the tuple
                                } else {
                                    // Single value extractor
                                    params.push(HandlerParam {
                                        name: param_name,
                                        extractor_type: type_name,
                                        inner_type: inner_type_str,
                                        tuple_index: None,
                                        ident: param_ident,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    params
}

/// Finds a handler parameter by name and generates code to extract its value
fn generate_param_extraction(
    param_name: &str,
    handler_params: &[HandlerParam],
) -> Result<TokenStream2, String> {
    // First, look for a direct match by parameter name
    for param in handler_params {
        if param.name == param_name {
            let param_ident = &param.ident;
            let param_var = format_ident!("__param_{}", param_name);

            // Generate extraction code based on extractor type
            // Note: We dereference the extractor to get the inner value
            return match param.extractor_type.as_str() {
                "Path" | "Query" | "Json" | "Form" => {
                    // Use deref (*) to get the inner value, then clone it
                    Ok(quote! {
                        let #param_var = (*#param_ident).clone();
                    })
                }
                _ => Err(format!(
                    "unsupported extractor type '{}' for parameter '{}'",
                    param.extractor_type, param_name
                )),
            };
        }
    }

    Err(format!(
        "parameter '{}' not found in handler. Available parameters: {}",
        param_name,
        handler_params
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

// =============================================================================
// Expression Compiler - compiles expression strings to Rust code at compile time
// =============================================================================

/// Compiles a security expression to Rust code.
/// Returns the parsed expression with code and metadata.
fn compile_expression(
    expr: &str,
    user_param: &proc_macro2::Ident,
    core_path: &TokenStream2,
) -> Result<ParsedExpression, String> {
    compile(expr, user_param, core_path, false)
}

/// Compiles a `#[post_authorize]` expression: `returnObject` is available
/// (as the variable `__return_object`, a reference to the handler result)
/// and `#param` references are not, since the handler has consumed its
/// parameters.
pub(crate) fn compile_post_expression(
    expr: &str,
    user_param: &proc_macro2::Ident,
    core_path: &TokenStream2,
) -> Result<TokenStream2, String> {
    compile(expr, user_param, core_path, true).map(|parsed| parsed.code)
}

fn compile(
    expr: &str,
    user_param: &proc_macro2::Ident,
    core_path: &TokenStream2,
    post: bool,
) -> Result<ParsedExpression, String> {
    let tokens = tokenize_expression(expr)?;
    if tokens.is_empty() {
        return Err("empty expression".to_string());
    }

    let mut parser = ExpressionParser::new(tokens, core_path.clone());
    parser.post = post;
    parser.parse(user_param)
}

/// Error for a `#param` reference in `#[post_authorize]`.
fn param_in_post_error(param: &str) -> String {
    format!(
        "#{} cannot be used in #[post_authorize]: the handler has already consumed its parameters; check them with #[pre_authorize]",
        param
    )
}

#[derive(Debug, Clone, PartialEq)]
enum ExprToken {
    Ident(String),
    String(String),
    /// Parameter reference: #param_name
    ParamRef(String),
    LParen,
    RParen,
    Comma,
    And,
    Or,
    Not,
    True,
    False,
    Dot,
    /// `==`
    Eq,
    /// `!=`
    Ne,
}

/// Represents a function argument - either a string literal or a parameter reference
#[derive(Debug, Clone)]
enum FunctionArg {
    /// A string literal argument: 'value'
    StringLit(String),
    /// An unquoted identifier: value (read as a string, except by hasPermission)
    Bare(String),
    /// A parameter reference: #param_name
    ParamRef(String),
}

fn tokenize_expression(expr: &str) -> Result<Vec<ExprToken>, String> {
    let mut tokens = Vec::new();
    let mut chars = expr.chars().peekable();

    while let Some(&c) = chars.peek() {
        match c {
            ' ' | '\t' | '\n' | '\r' => {
                chars.next();
            }
            '(' => {
                chars.next();
                tokens.push(ExprToken::LParen);
            }
            ')' => {
                chars.next();
                tokens.push(ExprToken::RParen);
            }
            ',' => {
                chars.next();
                tokens.push(ExprToken::Comma);
            }
            '\'' | '"' => {
                let quote = chars.next().unwrap();
                let mut value = String::new();
                loop {
                    match chars.next() {
                        Some(c) if c == quote => break,
                        Some('\\') => {
                            if let Some(escaped) = chars.next() {
                                value.push(escaped);
                            }
                        }
                        Some(c) => value.push(c),
                        None => return Err("unclosed string literal".to_string()),
                    }
                }
                tokens.push(ExprToken::String(value));
            }
            '&' => {
                chars.next();
                if chars.peek() == Some(&'&') {
                    chars.next();
                    tokens.push(ExprToken::And);
                } else {
                    return Err("expected && operator".to_string());
                }
            }
            '|' => {
                chars.next();
                if chars.peek() == Some(&'|') {
                    chars.next();
                    tokens.push(ExprToken::Or);
                } else {
                    return Err("expected || operator".to_string());
                }
            }
            '!' => {
                chars.next();
                if chars.peek() == Some(&'=') {
                    chars.next();
                    tokens.push(ExprToken::Ne);
                } else {
                    tokens.push(ExprToken::Not);
                }
            }
            '=' => {
                chars.next();
                if chars.peek() == Some(&'=') {
                    chars.next();
                    tokens.push(ExprToken::Eq);
                } else {
                    return Err("expected == operator".to_string());
                }
            }
            '.' => {
                chars.next();
                tokens.push(ExprToken::Dot);
            }
            // Parameter reference: #param_name
            '#' => {
                chars.next();
                let mut param_name = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_alphanumeric() || c == '_' {
                        param_name.push(c);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if param_name.is_empty() {
                    return Err("expected parameter name after '#'".to_string());
                }
                tokens.push(ExprToken::ParamRef(param_name));
            }
            'a'..='z' | 'A'..='Z' | '_' => {
                let mut ident = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_alphanumeric() || c == '_' {
                        ident.push(c);
                        chars.next();
                    } else {
                        break;
                    }
                }
                match ident.to_lowercase().as_str() {
                    "and" => tokens.push(ExprToken::And),
                    "or" => tokens.push(ExprToken::Or),
                    "not" => tokens.push(ExprToken::Not),
                    "true" => tokens.push(ExprToken::True),
                    "false" => tokens.push(ExprToken::False),
                    _ => tokens.push(ExprToken::Ident(ident)),
                }
            }
            _ => return Err(format!("unexpected character: '{}'", c)),
        }
    }

    Ok(tokens)
}

/// Result of parsing an expression - contains the code and any parameter references
struct ParsedExpression {
    /// The generated Rust code for the expression
    code: TokenStream2,
    /// Parameter references found in the expression (for custom functions)
    param_refs: Vec<String>,
    /// Whether the expression contains custom async functions
    has_custom_functions: bool,
    /// Handler parameters borrowed by hasPermission and comparisons (no clone)
    borrowed_param_refs: Vec<String>,
}

struct ExpressionParser {
    tokens: Vec<ExprToken>,
    pos: usize,
    /// Collected parameter references from custom function calls
    param_refs: Vec<String>,
    /// Whether we've seen any custom (non-builtin) functions
    has_custom_functions: bool,
    /// Parameter references used as hasPermission targets or in comparisons
    borrowed_param_refs: Vec<String>,
    core_path: TokenStream2,
    /// Compiling for `#[post_authorize]`: `returnObject` is allowed, `#param`
    /// is not
    post: bool,
}

impl ExpressionParser {
    fn new(tokens: Vec<ExprToken>, core_path: TokenStream2) -> Self {
        ExpressionParser {
            tokens,
            pos: 0,
            param_refs: Vec::new(),
            has_custom_functions: false,
            borrowed_param_refs: Vec::new(),
            core_path,
            post: false,
        }
    }

    fn peek(&self) -> Option<&ExprToken> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Option<ExprToken> {
        let token = self.tokens.get(self.pos).cloned();
        self.pos += 1;
        token
    }

    fn parse(mut self, user: &proc_macro2::Ident) -> Result<ParsedExpression, String> {
        let code = self.parse_or(user)?;
        // Trailing tokens are an error: silently dropping them would compile
        // `hasRole('USER') denyAll()` as `hasRole('USER')`.
        if let Some(token) = self.peek() {
            return Err(format!("unexpected token after expression: {:?}", token));
        }
        Ok(ParsedExpression {
            code,
            param_refs: self.param_refs,
            has_custom_functions: self.has_custom_functions,
            borrowed_param_refs: self.borrowed_param_refs,
        })
    }

    fn parse_or(&mut self, user: &proc_macro2::Ident) -> Result<TokenStream2, String> {
        let mut left = self.parse_and(user)?;

        while matches!(self.peek(), Some(ExprToken::Or)) {
            self.advance();
            let right = self.parse_and(user)?;
            left = quote! { (#left) || (#right) };
        }

        Ok(left)
    }

    fn parse_and(&mut self, user: &proc_macro2::Ident) -> Result<TokenStream2, String> {
        let mut left = self.parse_unary(user)?;

        while matches!(self.peek(), Some(ExprToken::And)) {
            self.advance();
            let right = self.parse_unary(user)?;
            left = quote! { (#left) && (#right) };
        }

        Ok(left)
    }

    fn parse_unary(&mut self, user: &proc_macro2::Ident) -> Result<TokenStream2, String> {
        if matches!(self.peek(), Some(ExprToken::Not)) {
            self.advance();
            let expr = self.parse_unary(user)?;
            return Ok(quote! { !(#expr) });
        }

        self.parse_primary(user)
    }

    fn parse_primary(&mut self, user: &proc_macro2::Ident) -> Result<TokenStream2, String> {
        match self.peek().cloned() {
            Some(ExprToken::True) => {
                self.advance();
                Ok(quote! { true })
            }
            Some(ExprToken::False) => {
                self.advance();
                Ok(quote! { false })
            }
            Some(ExprToken::LParen) => {
                self.advance();
                let expr = self.parse_or(user)?;
                if !matches!(self.peek(), Some(ExprToken::RParen)) {
                    return Err("unclosed parenthesis".to_string());
                }
                self.advance();
                Ok(quote! { (#expr) })
            }
            Some(ExprToken::Ident(name))
                if matches!(self.tokens.get(self.pos + 1), Some(ExprToken::LParen)) =>
            {
                self.advance();
                self.parse_function_call(&name, user)
            }
            Some(ExprToken::Ident(name))
                if !matches!(
                    self.tokens.get(self.pos + 1),
                    Some(ExprToken::Dot | ExprToken::Eq | ExprToken::Ne)
                ) =>
            {
                Err(format!("expected '(' after function name '{}'", name))
            }
            Some(ExprToken::Ident(_) | ExprToken::String(_) | ExprToken::ParamRef(_)) => {
                self.parse_comparison(user)
            }
            Some(token) => Err(format!("unexpected token: {:?}", token)),
            None => Err("unexpected end of expression".to_string()),
        }
    }

    /// `operand ('==' | '!=') operand`. Both sides are compared in their
    /// `Display` form.
    fn parse_comparison(&mut self, user: &proc_macro2::Ident) -> Result<TokenStream2, String> {
        let left = self.parse_operand(user)?;
        let op = match self.advance() {
            Some(ExprToken::Eq) => quote! { == },
            Some(ExprToken::Ne) => quote! { != },
            Some(token) => return Err(format!("expected == or != but found {:?}", token)),
            None => return Err("expected == or != at end of expression".to_string()),
        };
        let right = self.parse_operand(user)?;
        Ok(quote! {
            ::std::string::ToString::to_string(&#left) #op ::std::string::ToString::to_string(&#right)
        })
    }

    /// A quoted string, a property of the authentication
    /// (`authentication.name`, `principal.username`) or a handler parameter
    /// with optional fields (`#post.owner`).
    fn parse_operand(&mut self, user: &proc_macro2::Ident) -> Result<TokenStream2, String> {
        match self.advance() {
            Some(ExprToken::String(value)) => Ok(quote! { #value }),
            Some(ExprToken::Ident(first)) if first == "returnObject" => {
                if !self.post {
                    return Err("returnObject is only available in #[post_authorize]".to_string());
                }
                let fields = self.parse_field_path(Vec::new())?;
                let fields = fields.iter().map(|f| format_ident!("{}", f));
                Ok(quote! { __return_object #(.#fields)* })
            }
            Some(ExprToken::Ident(first)) => {
                let path = self.parse_field_path(vec![first])?;
                match path.join(".").as_str() {
                    "authentication.name" | "principal.username" => {
                        Ok(quote! { #user.get_username() })
                    }
                    other => Err(format!(
                        "unknown property '{}' (expected authentication.name or principal.username, a quoted string or a #parameter)",
                        other
                    )),
                }
            }
            Some(ExprToken::ParamRef(param)) => {
                if self.post {
                    return Err(param_in_post_error(&param));
                }
                let fields = self.parse_field_path(Vec::new())?;
                if !self.borrowed_param_refs.contains(&param) {
                    self.borrowed_param_refs.push(param.clone());
                }
                let ident = format_ident!("{}", param);
                let fields = fields.iter().map(|f| format_ident!("{}", f));
                Ok(quote! { (*#ident) #(.#fields)* })
            }
            Some(token) => Err(format!("unexpected token in comparison: {:?}", token)),
            None => Err("unexpected end of expression".to_string()),
        }
    }

    /// Reads `.field` segments following an operand.
    fn parse_field_path(&mut self, mut path: Vec<String>) -> Result<Vec<String>, String> {
        while matches!(self.peek(), Some(ExprToken::Dot)) {
            self.advance();
            match self.advance() {
                Some(ExprToken::Ident(field)) => path.push(field),
                Some(token) => {
                    return Err(format!(
                        "expected a field name after '.', found {:?}",
                        token
                    ))
                }
                None => return Err("expected a field name after '.'".to_string()),
            }
        }
        Ok(path)
    }

    fn parse_function_call(
        &mut self,
        name: &str,
        user: &proc_macro2::Ident,
    ) -> Result<TokenStream2, String> {
        // Expect opening parenthesis
        if !matches!(self.peek(), Some(ExprToken::LParen)) {
            return Err(format!("expected '(' after function name '{}'", name));
        }
        self.advance();

        // Parse arguments (can be strings, identifiers, or param refs)
        let mut args: Vec<FunctionArg> = Vec::new();
        if !matches!(self.peek(), Some(ExprToken::RParen)) {
            loop {
                match self.peek().cloned() {
                    Some(ExprToken::String(s)) => {
                        self.advance();
                        args.push(FunctionArg::StringLit(s));
                    }
                    Some(ExprToken::Ident(s)) => {
                        // Bare words are read as strings by most functions;
                        // here that would silently pass the text
                        // "returnObject" instead of the result.
                        if self.post && s == "returnObject" {
                            return Err(format!(
                                "returnObject cannot be passed to '{}'; compare its fields with == or !=",
                                name
                            ));
                        }
                        self.advance();
                        args.push(FunctionArg::Bare(s));
                    }
                    Some(ExprToken::ParamRef(param_name)) => {
                        if self.post {
                            return Err(param_in_post_error(&param_name));
                        }
                        self.advance();
                        args.push(FunctionArg::ParamRef(param_name));
                    }
                    Some(token) => {
                        return Err(format!(
                            "unexpected token in function arguments: {:?}",
                            token
                        ))
                    }
                    None => return Err("unclosed function call".to_string()),
                }

                match self.peek() {
                    Some(ExprToken::Comma) => {
                        self.advance();
                    }
                    Some(ExprToken::RParen) => break,
                    Some(token) => {
                        return Err(format!("unexpected token: {:?}", token));
                    }
                    None => return Err("unclosed function call".to_string()),
                }
            }
        }

        // Expect closing parenthesis
        if !matches!(self.peek(), Some(ExprToken::RParen)) {
            return Err("unclosed function call".to_string());
        }
        self.advance();

        // Check if this is a built-in function or custom function
        if Self::is_builtin_function(name) {
            if Self::normalize_builtin_function(name) == "hasPermission" {
                return self.generate_has_permission_code(name, &args, user);
            }
            self.generate_builtin_function_code(name, &args, user)
        } else {
            self.has_custom_functions = true;
            // Track parameter references so the handler values get extracted
            for arg in &args {
                if let FunctionArg::ParamRef(param_name) = arg {
                    if !self.param_refs.contains(param_name) {
                        self.param_refs.push(param_name.clone());
                    }
                }
            }
            self.generate_custom_function_code(name, &args, user)
        }
    }

    fn is_builtin_function(name: &str) -> bool {
        matches!(
            name,
            // camelCase (Spring Security style)
            "hasRole"
                | "hasAnyRole"
                | "hasAuthority"
                | "hasAnyAuthority"
                | "isAuthenticated"
                | "isAnonymous"
                | "isFullyAuthenticated"
                | "isRememberMe"
                | "hasIpAddress"
                | "permitAll"
                | "denyAll"
                | "hasPermission"
                // snake_case (Rust style)
                | "has_role"
                | "has_any_role"
                | "has_authority"
                | "has_any_authority"
                | "is_authenticated"
                | "is_anonymous"
                | "is_fully_authenticated"
                | "is_remember_me"
                | "has_ip_address"
                | "permit_all"
                | "deny_all"
                | "has_permission"
        )
    }

    /// Normalizes a built-in function name to its canonical form for code generation.
    /// Both camelCase and snake_case are accepted.
    fn normalize_builtin_function(name: &str) -> &'static str {
        match name {
            "hasRole" | "has_role" => "hasRole",
            "hasAnyRole" | "has_any_role" => "hasAnyRole",
            "hasAuthority" | "has_authority" => "hasAuthority",
            "hasAnyAuthority" | "has_any_authority" => "hasAnyAuthority",
            "isAuthenticated" | "is_authenticated" => "isAuthenticated",
            "isAnonymous" | "is_anonymous" => "isAnonymous",
            "isFullyAuthenticated" | "is_fully_authenticated" => "isFullyAuthenticated",
            "isRememberMe" | "is_remember_me" => "isRememberMe",
            "hasIpAddress" | "has_ip_address" => "hasIpAddress",
            "permitAll" | "permit_all" => "permitAll",
            "denyAll" | "deny_all" => "denyAll",
            "hasPermission" | "has_permission" => "hasPermission",
            // This should never be reached if is_builtin_function was called first
            _ => unreachable!(
                "normalize_builtin_function called with non-builtin: {}",
                name
            ),
        }
    }

    fn generate_builtin_function_code(
        &self,
        name: &str,
        args: &[FunctionArg],
        user: &proc_macro2::Ident,
    ) -> Result<TokenStream2, String> {
        // Extract string literals for built-in functions (they don't support param refs)
        let string_args: Result<Vec<&str>, String> = args
            .iter()
            .map(|arg| match arg {
                FunctionArg::StringLit(s) | FunctionArg::Bare(s) => Ok(s.as_str()),
                FunctionArg::ParamRef(p) => Err(format!(
                    "built-in function '{}' does not support parameter references (got #{})",
                    name, p
                )),
            })
            .collect();
        let string_args = string_args?;

        // Normalize function name to handle both camelCase and snake_case
        let canonical_name = Self::normalize_builtin_function(name);
        check_argument_count(name, canonical_name, args.len())?;

        match canonical_name {
            "hasRole" => {
                let role = string_args[0];
                Ok(quote! { #user.has_role(#role) })
            }
            "hasAnyRole" => Ok(quote! { #user.has_any_role(&[#(#string_args),*]) }),
            "hasAuthority" => {
                let authority = string_args[0];
                Ok(quote! { #user.has_authority(#authority) })
            }
            "hasAnyAuthority" => Ok(quote! { #user.has_any_authority(&[#(#string_args),*]) }),
            "isAuthenticated" => {
                // AuthenticatedUser extractor guarantees authentication
                Ok(quote! { true })
            }
            "isAnonymous" => {
                // AuthenticatedUser extractor guarantees authentication
                Ok(quote! { false })
            }
            "isFullyAuthenticated" => Ok(quote! { #user.is_fully_authenticated() }),
            "isRememberMe" => Ok(quote! { #user.is_remember_me() }),
            "hasIpAddress" => {
                let spec = match (args, string_args.as_slice()) {
                    ([FunctionArg::StringLit(_)], [spec]) => *spec,
                    _ => {
                        return Err(format!(
                            "{} expects one quoted network such as '10.0.0.0/8'",
                            name
                        ))
                    }
                };
                validate_ip_spec(spec).map_err(|err| format!("{}: {}", name, err))?;
                let core_path = &self.core_path;
                // An unknown client address rejects the request here instead
                // of reading as `false`, which `not` would turn into a grant.
                Ok(quote! {
                    match #user.check_ip_address(#spec) {
                        ::std::result::Result::Ok(__matched) => __matched,
                        ::std::result::Result::Err(_) => {
                            return ::std::result::Result::Err(#core_path::http::error::AuthError::Forbidden);
                        }
                    }
                })
            }
            "permitAll" => Ok(quote! { true }),
            "denyAll" => Ok(quote! { false }),
            _ => unreachable!("is_builtin_function should have caught this"),
        }
    }

    /// `hasPermission(target, 'perm')` and
    /// `hasPermission(targetId, 'Type', 'perm')`, answered by the user's
    /// `PermissionEvaluator`.
    fn generate_has_permission_code(
        &mut self,
        name: &str,
        args: &[FunctionArg],
        user: &proc_macro2::Ident,
    ) -> Result<TokenStream2, String> {
        // The permission and the target type must be quoted: a bare word
        // here is more likely a forgotten `#` or quote than a constant.
        let quoted = |arg: &FunctionArg, what: &str| -> Result<String, String> {
            match arg {
                FunctionArg::StringLit(s) => Ok(s.clone()),
                FunctionArg::Bare(s) => Err(format!(
                    "{}: the {} must be a quoted string, got bare '{}'",
                    name, what, s
                )),
                FunctionArg::ParamRef(p) => Err(format!(
                    "{}: the {} must be a quoted string, got #{}",
                    name, what, p
                )),
            }
        };

        let call = match args {
            [target, permission] => {
                let permission = quoted(permission, "permission")?;
                // A literal target reaches the evaluator as a `String`.
                let target = self.permission_target(name, target, |s| {
                    quote! { &::std::string::String::from(#s) }
                })?;
                quote! { #user.check_permission(#target, #permission) }
            }
            [target_id, target_type, permission] => {
                let target_type = quoted(target_type, "target type")?;
                let permission = quoted(permission, "permission")?;
                let target_id = self.permission_target(name, target_id, |s| quote! { #s })?;
                quote! { #user.check_permission_by_id(#target_id, #target_type, #permission) }
            }
            _ => {
                return Err(format!(
                    "{} expects (target, 'permission') or (targetId, 'TargetType', 'permission'), got {} argument(s)",
                    name,
                    args.len()
                ))
            }
        };

        let core_path = &self.core_path;
        // An evaluator error, or no evaluator at all, rejects the request
        // here instead of reading as `false`, which `not` would turn into a
        // grant.
        Ok(quote! {
            match #call.await {
                ::std::result::Result::Ok(__granted) => __granted,
                ::std::result::Result::Err(_) => {
                    return ::std::result::Result::Err(#core_path::http::error::AuthError::Forbidden);
                }
            }
        })
    }

    /// Tokens for a hasPermission target: a borrowed handler parameter
    /// (`#param`) or a quoted literal. A bare word is rejected.
    fn permission_target(
        &mut self,
        name: &str,
        arg: &FunctionArg,
        literal: impl Fn(&str) -> TokenStream2,
    ) -> Result<TokenStream2, String> {
        match arg {
            FunctionArg::ParamRef(p) => {
                if !self.borrowed_param_refs.contains(p) {
                    self.borrowed_param_refs.push(p.clone());
                }
                let ident = format_ident!("{}", p);
                Ok(quote! { &*#ident })
            }
            FunctionArg::StringLit(s) => Ok(literal(s)),
            FunctionArg::Bare(s) => Err(format!(
                "{}: write #{} for a handler parameter or '{}' for a literal target",
                name, s, s
            )),
        }
    }

    fn generate_custom_function_code(
        &self,
        name: &str,
        args: &[FunctionArg],
        user: &proc_macro2::Ident,
    ) -> Result<TokenStream2, String> {
        let func_ident = format_ident!("{}", name);

        // Generate argument tokens
        let arg_tokens: Vec<TokenStream2> = args
            .iter()
            .map(|arg| match arg {
                FunctionArg::StringLit(s) | FunctionArg::Bare(s) => quote! { #s },
                FunctionArg::ParamRef(param_name) => {
                    let param_var = format_ident!("__param_{}", param_name);
                    quote! { #param_var }
                }
            })
            .collect();

        // Custom functions are called with user as first argument, then the other args
        // The function signature should be: async fn name(user: &User, ...) -> bool
        // Use &* to dereference AuthenticatedUser (which implements Deref<Target=User>)
        Ok(quote! { #func_ident(&*#user, #(#arg_tokens),*).await })
    }
}

/// A `#[post_authorize]` attribute still on the function, i.e. written below
/// `#[pre_authorize]`.
fn post_authorize_below(item_fn: &ItemFn) -> Option<&syn::Attribute> {
    item_fn.attrs.iter().find(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "post_authorize")
    })
}

/// Checks the number of arguments of a built-in function, with the rules of
/// the runtime parser of the core crate. `hasPermission` and `hasIpAddress`
/// check theirs with their types.
///
/// An argument that the generated code would leave out turns
/// `not hasRole('BANNED', 'SUSPENDED')` into a grant for a suspended user.
fn check_argument_count(name: &str, canonical_name: &str, count: usize) -> Result<(), String> {
    let (accepted, expected) = match canonical_name {
        "hasRole" => (count == 1, "exactly one role; use hasAnyRole for several"),
        "hasAuthority" => (
            count == 1,
            "exactly one authority; use hasAnyAuthority for several",
        ),
        "hasAnyRole" => (count >= 1, "at least one role"),
        "hasAnyAuthority" => (count >= 1, "at least one authority"),
        "isAuthenticated"
        | "isAnonymous"
        | "isFullyAuthenticated"
        | "isRememberMe"
        | "permitAll"
        | "denyAll" => (count == 0, "no argument"),
        _ => return Ok(()),
    };
    if accepted {
        Ok(())
    } else {
        Err(format!(
            "'{}' takes {} (found {} argument(s))",
            name, expected, count
        ))
    }
}

/// Checks a `hasIpAddress` argument at compile time, with the rules of
/// `IpAddressMatcher::new` in the core crate.
fn validate_ip_spec(spec: &str) -> Result<(), String> {
    let (address, prefix) = match spec.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (spec, None),
    };
    let max = match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => 32,
        Ok(std::net::IpAddr::V6(_)) => 128,
        Err(_) => return Err(format!("invalid IP address in '{}'", spec)),
    };
    match prefix {
        None => Ok(()),
        Some(p)
            if !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u32>().is_ok_and(|p| p <= max) =>
        {
            Ok(())
        }
        Some(_) => Err(format!("invalid prefix length in '{}'", spec)),
    }
}

/// Flexible method security annotation with SpEL-like expressions.
///
/// # Spring Security Equivalent
/// `@PreAuthorize("...")`
///
/// # Usage
/// ```ignore
/// use actix_security::http::security::AuthenticatedUser;
/// use actix_security_codegen::pre_authorize;
///
/// // Expression syntax (Spring Security-like)
/// #[pre_authorize("hasRole('ADMIN') OR hasAuthority('users:write')")]
/// #[get("/admin")]
/// async fn admin(user: AuthenticatedUser) -> impl Responder {
///     HttpResponse::Ok().body("Admin")
/// }
///
/// // Complex expressions with AND, OR, NOT
/// #[pre_authorize("(hasRole('ADMIN') OR hasRole('MANAGER')) AND hasAuthority('users:read')")]
/// #[get("/management")]
/// async fn management(user: AuthenticatedUser) -> impl Responder {
///     HttpResponse::Ok().body("Management")
/// }
///
/// // Check authentication only
/// #[pre_authorize(authenticated)]
/// #[get("/protected")]
/// async fn protected(user: AuthenticatedUser) -> impl Responder {
///     HttpResponse::Ok().body("Protected")
/// }
///
/// // Check single role (shorthand)
/// #[pre_authorize(role = "ADMIN")]
/// #[get("/admin-only")]
/// async fn admin_only(user: AuthenticatedUser) -> impl Responder {
///     HttpResponse::Ok().body("Admin Only")
/// }
///
/// // Check multiple roles (OR logic)
/// #[pre_authorize(roles = ["ADMIN", "MANAGER"])]
/// #[get("/managers")]
/// async fn managers(user: AuthenticatedUser) -> impl Responder {
///     HttpResponse::Ok().body("Managers")
/// }
///
/// // Check authority
/// #[pre_authorize(authority = "users:read")]
/// #[get("/api/users")]
/// async fn get_users(user: AuthenticatedUser) -> impl Responder {
///     HttpResponse::Ok().body("Users")
/// }
///
/// // Check multiple authorities (OR logic)
/// #[pre_authorize(authorities = ["users:read", "users:write"])]
/// #[get("/api/users/manage")]
/// async fn manage_users(user: AuthenticatedUser) -> impl Responder {
///     HttpResponse::Ok().body("Manage users")
/// }
/// ```
///
/// # Custom Authorization Functions
///
/// You can use custom async functions with parameter references (Spring Security style):
///
/// ```ignore
/// // Define your custom authorization function
/// // It must be async and return bool, with user as first parameter
/// pub async fn is_tenant_admin(user: &User, tenant_id: i64) -> bool {
///     user.has_authority(&format!("tenant:{}:admin", tenant_id))
/// }
///
/// // Use #param_name to reference handler parameters
/// #[pre_authorize("is_tenant_admin(#tenant_id)")]
/// #[get("/tenants/{tenant_id}")]
/// async fn get_tenant(
///     tenant_id: Path<i64>,
///     user: AuthenticatedUser,
/// ) -> impl Responder {
///     HttpResponse::Ok().body("Tenant data")
/// }
///
/// // Combine with built-in functions
/// #[pre_authorize("hasRole('ADMIN') OR is_tenant_admin(#tenant_id)")]
/// #[get("/tenants/{tenant_id}/settings")]
/// async fn get_tenant_settings(
///     tenant_id: Path<i64>,
///     user: AuthenticatedUser,
/// ) -> impl Responder {
///     HttpResponse::Ok().body("Tenant settings")
/// }
///
/// // Multiple parameters
/// pub async fn can_access_document(user: &User, tenant_id: i64, doc_id: String) -> bool {
///     // Custom authorization logic
///     true
/// }
///
/// #[pre_authorize("can_access_document(#tenant_id, #doc_id)")]
/// #[get("/tenants/{tenant_id}/documents/{doc_id}")]
/// async fn get_document(
///     tenant_id: Path<i64>,
///     doc_id: Path<String>,
///     user: AuthenticatedUser,
/// ) -> impl Responder {
///     HttpResponse::Ok().body("Document")
/// }
/// ```
///
/// ## Supported Extractor Types for #param
///
/// - `Path<T>` - URL path parameters
/// - `Query<T>` - Query string parameters
/// - `Json<T>` - JSON request body
/// - `Form<T>` - Form data
///
/// # Supported Expression Functions
///
/// ## Built-in Functions
/// - `hasRole('ROLE')` - Check if user has the specified role
/// - `hasAnyRole('ROLE1', 'ROLE2')` - Check if user has any of the roles
/// - `hasAuthority('AUTH')` - Check if user has the specified authority
/// - `hasAnyAuthority('AUTH1', 'AUTH2')` - Check if user has any authority
/// - `isAuthenticated()` - Check if user is authenticated (always true with AuthenticatedUser)
/// - `isAnonymous()` - Always false with AuthenticatedUser
/// - `isFullyAuthenticated()` - Check the user did not log in from a
///   remember-me cookie
/// - `isRememberMe()` - Check the user logged in from a remember-me cookie
/// - `hasIpAddress('10.0.0.0/8')` - Check the client address is in an IPv4 or
///   IPv6 network; an invalid network is a compile error, and an unknown
///   address answers 403, even under `not`
/// - `permitAll()` - Always returns true
/// - `denyAll()` - Always returns false
/// - `hasPermission(#target, 'perm')` - Asks the configured
///   `PermissionEvaluator` about the value of the handler parameter `target`
/// - `hasPermission(#id, 'Type', 'perm')` - Same, for the object of type
///   `Type` whose id is the value of `id` (passed in its `Display` form)
///
/// `hasPermission` needs `SecurityTransform::permission_evaluator(...)`.
/// When the call is evaluated without one, or the evaluator returns an
/// error, the handler answers 403, even under `not`; `and` / `or` still
/// short-circuit before reaching it. The permission and target
/// type must be quoted strings, and the target a `#param` or a quoted literal.
///
/// ```ignore
/// #[pre_authorize("hasRole('ADMIN') or hasPermission(#id, 'Post', 'edit')")]
/// #[put("/posts/{id}")]
/// async fn edit_post(id: Path<i64>, user: AuthenticatedUser) -> impl Responder {
///     HttpResponse::Ok()
/// }
/// ```
///
/// ## Principal and comparisons
///
/// `authentication.name` and `principal.username` are the username. They
/// can be compared with `==` or `!=` to a quoted string or to a handler
/// parameter, optionally followed by fields (`#username`, `#post.owner`,
/// borrowed from the `Path`, `Query`, `Json` or `Form` extractor). Both sides
/// are compared in their `Display` form.
///
/// ```ignore
/// #[pre_authorize("hasRole('ADMIN') or #username == authentication.name")]
/// #[get("/users/{username}")]
/// async fn profile(username: Path<String>, user: AuthenticatedUser) -> impl Responder {
///     HttpResponse::Ok()
/// }
/// ```
///
/// A built-in function called with another number of arguments is a compile
/// error.
///
/// ## Custom Functions
/// Any function matching signature: `async fn name(user: &User, ...) -> bool`
///
/// # Operators
///
/// - `AND` / `and` / `&&` - Logical AND
/// - `OR` / `or` / `||` - Logical OR
/// - `NOT` / `not` / `!` - Logical NOT
/// - `(` `)` - Grouping for precedence
pub fn pre_authorize_impl(attrs: TokenStream, input: TokenStream) -> TokenStream {
    let item_fn = parse_macro_input!(input as ItemFn);
    let args = parse_macro_input!(attrs as PreAuthorizeArgs);

    // Expanded after this macro, #[post_authorize] would check the result
    // wrapped in `Result<_, AuthError>`; refuse the order instead of
    // producing confusing type errors.
    if let Some(attr) = post_authorize_below(&item_fn) {
        return syn::Error::new_spanned(
            attr,
            "write #[post_authorize] above #[pre_authorize], not below it",
        )
        .to_compile_error()
        .into();
    }

    let user_param = match find_user_param(&item_fn) {
        Some(param) => param,
        None => return missing_user_param_error(&item_fn, "pre_authorize"),
    };

    // Extract handler parameters for potential #param references
    let handler_params = extract_handler_params(&item_fn);

    let attrs = &item_fn.attrs;
    let vis = &item_fn.vis;
    let sig = &item_fn.sig;
    let block = &item_fn.block;
    let fn_name = &sig.ident;
    let inputs = &sig.inputs;
    let asyncness = &sig.asyncness;
    let generics = &sig.generics;

    let original_return = match &sig.output {
        ReturnType::Default => quote! { () },
        ReturnType::Type(_, ty) => quote! { #ty },
    };

    let core_path = core_crate_path();

    let check_code = match args.check {
        PreAuthorizeCheck::Authenticated => {
            // AuthenticatedUser extractor already handles this, but we keep it for explicitness
            quote! {
                // Authentication check (handled by AuthenticatedUser extractor)
                let _ = &#user_param;
            }
        }
        PreAuthorizeCheck::Roles(roles) => {
            quote! {
                // Role check generated by #[pre_authorize(role = ...)]
                let __required_roles: &[&str] = &[#(#roles),*];
                if !#user_param.has_any_role(__required_roles) {
                    return ::std::result::Result::Err(#core_path::http::error::AuthError::Forbidden);
                }
            }
        }
        PreAuthorizeCheck::Authorities(authorities) => {
            quote! {
                // Authority check generated by #[pre_authorize(authority = ...)]
                let __required_authorities: &[&str] = &[#(#authorities),*];
                if !#user_param.has_any_authority(__required_authorities) {
                    return ::std::result::Result::Err(#core_path::http::error::AuthError::Forbidden);
                }
            }
        }
        PreAuthorizeCheck::Expression(expr) => {
            match compile_expression(&expr.value(), &user_param, &core_path) {
                Ok(parsed_expr) => {
                    let expr_code = parsed_expr.code;

                    // hasPermission targets are borrowed from the handler
                    // parameters; check they exist as supported extractors.
                    for param_ref in &parsed_expr.borrowed_param_refs {
                        if let Err(err) = generate_param_extraction(param_ref, &handler_params) {
                            let err_msg = format!("invalid parameter reference: {}", err);
                            return syn::Error::new_spanned(&item_fn.sig.ident, err_msg)
                                .to_compile_error()
                                .into();
                        }
                    }

                    // If expression has custom functions with param refs, generate extraction code
                    if parsed_expr.has_custom_functions && !parsed_expr.param_refs.is_empty() {
                        // Generate extraction code for each referenced parameter
                        let mut extraction_code = Vec::new();
                        for param_ref in &parsed_expr.param_refs {
                            match generate_param_extraction(param_ref, &handler_params) {
                                Ok(code) => extraction_code.push(code),
                                Err(err) => {
                                    let err_msg = format!("invalid parameter reference: {}", err);
                                    return syn::Error::new_spanned(&item_fn.sig.ident, err_msg)
                                        .to_compile_error()
                                        .into();
                                }
                            }
                        }

                        quote! {
                            // Parameter extraction for custom authorization function
                            #(#extraction_code)*
                            // Expression check generated by #[pre_authorize("...")]
                            if !(#expr_code) {
                                return ::std::result::Result::Err(#core_path::http::error::AuthError::Forbidden);
                            }
                        }
                    } else {
                        quote! {
                            // Expression check generated by #[pre_authorize("...")]
                            if !(#expr_code) {
                                return ::std::result::Result::Err(#core_path::http::error::AuthError::Forbidden);
                            }
                        }
                    }
                }
                Err(err) => {
                    let err_msg = format!("invalid security expression: {}", err);
                    return syn::Error::new_spanned(&expr, err_msg)
                        .to_compile_error()
                        .into();
                }
            }
        }
    };

    let expanded = quote! {
        #(#attrs)*
        #vis #asyncness fn #fn_name #generics(#inputs) -> ::std::result::Result<#original_return, #core_path::http::error::AuthError> {
            {
                #check_code
            }

            ::std::result::Result::Ok(#block)
        }
    };

    expanded.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(expr: &str) -> Result<String, String> {
        let user = format_ident!("user");
        compile_expression(expr, &user, &quote! { ::core_path })
            .map(|parsed| parsed.code.to_string())
    }

    fn compile_err(expr: &str) -> String {
        compile(expr).expect_err(expr)
    }

    #[test]
    fn has_permission_by_id_borrows_the_parameter() {
        let user = format_ident!("user");
        let parsed = compile_expression(
            "hasPermission(#id, 'Post', 'edit')",
            &user,
            &quote! { ::core_path },
        )
        .unwrap();
        let code = parsed.code.to_string();
        assert!(code.contains("check_permission_by_id"), "{code}");
        assert!(code.contains("& * id"), "{code}");
        assert!(code.contains("AuthError :: Forbidden"), "{code}");
        assert_eq!(parsed.borrowed_param_refs, vec!["id".to_string()]);
        // Borrowed, not cloned through the custom-function extraction.
        assert!(parsed.param_refs.is_empty());
        assert!(!parsed.has_custom_functions);
    }

    #[test]
    fn has_permission_object_form_and_snake_case() {
        let code = compile("has_permission(#post, 'read')").unwrap();
        assert!(code.contains("check_permission"), "{code}");
        assert!(!code.contains("check_permission_by_id"), "{code}");
    }

    #[test]
    fn has_permission_literal_targets() {
        let code = compile("hasPermission('42', 'Post', 'read')").unwrap();
        assert!(code.contains("\"42\""), "{code}");
        let code = compile("hasPermission('public', 'read')").unwrap();
        assert!(code.contains("String :: from"), "{code}");
    }

    #[test]
    fn has_permission_wrong_arity_is_rejected() {
        for expr in [
            "hasPermission()",
            "hasPermission('read')",
            "hasPermission(#id, 'Post', 'read', 'x')",
        ] {
            assert!(compile_err(expr).contains("expects"), "{expr}");
        }
    }

    #[test]
    fn has_permission_bare_target_is_rejected() {
        let err = compile_err("hasPermission(id, 'Post', 'read')");
        assert!(err.contains("#id"), "{err}");
        let err = compile_err("hasPermission(post, 'read')");
        assert!(err.contains("#post"), "{err}");
    }

    #[test]
    fn has_permission_unquoted_or_param_permission_is_rejected() {
        assert!(compile_err("hasPermission(#id, 'Post', read)").contains("quoted"));
        assert!(compile_err("hasPermission(#id, Post, 'read')").contains("quoted"));
        assert!(compile_err("hasPermission(#id, 'Post', #perm)").contains("quoted"));
        assert!(compile_err("hasPermission(#post, #perm)").contains("quoted"));
    }

    #[test]
    fn has_permission_malformed_call_is_rejected() {
        assert!(compile("hasPermission(#id, 'Post', 'read'").is_err());
        assert!(compile("hasPermission #id").is_err());
        assert!(compile("hasPermission(#, 'read')").is_err());
    }

    #[test]
    fn authentication_state_functions() {
        assert!(compile("isFullyAuthenticated()")
            .unwrap()
            .contains("is_fully_authenticated"));
        assert!(compile("is_remember_me()")
            .unwrap()
            .contains("is_remember_me"));
        assert_eq!(compile("isAnonymous()").unwrap(), "false");
    }

    #[test]
    fn has_ip_address_checks_the_network_at_compile_time() {
        let code = compile("hasIpAddress('10.0.0.0/8')").unwrap();
        assert!(code.contains("check_ip_address (\"10.0.0.0/8\")"), "{code}");
        assert!(code.contains("AuthError :: Forbidden"), "{code}");
        assert!(compile("has_ip_address('2001:db8::/32')").is_ok());
        assert!(compile("hasIpAddress('::1')").is_ok());
        for expr in [
            "hasIpAddress('10.0.0.0/33')",
            "hasIpAddress('10.0.0.0/+8')",
            "hasIpAddress('10.0.0/8')",
            "hasIpAddress('::/129')",
            "hasIpAddress('localhost')",
            "hasIpAddress(10)",
            "hasIpAddress()",
            "hasIpAddress('10.0.0.0/8', '::1')",
            "hasIpAddress(#ip)",
        ] {
            assert!(compile(expr).is_err(), "{expr}");
        }
    }

    #[test]
    fn principal_comparisons() {
        let user = format_ident!("user");
        let parsed = compile_expression(
            "#username == authentication.name or principal.username != #post.owner",
            &user,
            &quote! { ::core_path },
        )
        .unwrap();
        let code = parsed.code.to_string();
        assert!(code.contains("(* username)"), "{code}");
        assert!(code.contains("(* post) . owner"), "{code}");
        assert!(code.contains("user . get_username ()"), "{code}");
        assert!(code.contains("=="), "{code}");
        assert!(code.contains("!="), "{code}");
        assert_eq!(
            parsed.borrowed_param_refs,
            vec!["username".to_string(), "post".to_string()]
        );
        assert!(compile("'alice' == authentication.name").is_ok());
        assert!(compile("not authentication.name == 'bob'").is_ok());
    }

    #[test]
    fn malformed_comparisons_are_rejected() {
        assert!(compile_err("authentication.password == 'x'").contains("unknown property"));
        assert!(compile_err("principal == 'x'").contains("unknown property"));
        assert!(compile_err("bob == authentication.name").contains("unknown property"));
        assert!(compile("authentication.name").is_err());
        assert!(compile("authentication.name ==").is_err());
        assert!(compile("authentication.name = 'x'").is_err());
        assert!(compile("#post. == 'x'").is_err());
        assert!(compile("hasRole('A') == 'x'").is_err());
        assert!(compile_err("hasRole").contains("expected '('"));
    }

    #[test]
    fn post_authorize_below_is_detected() {
        let below: ItemFn = syn::parse_quote! {
            #[actix_security::post_authorize("returnObject.owner == authentication.name")]
            #[get("/x")]
            async fn x(user: AuthenticatedUser) -> Json<Doc> { todo!() }
        };
        assert!(post_authorize_below(&below).is_some());
        let alone: ItemFn = syn::parse_quote! {
            #[get("/x")]
            async fn x(user: AuthenticatedUser) -> Json<Doc> { todo!() }
        };
        assert!(post_authorize_below(&alone).is_none());
    }

    #[test]
    fn return_object_is_only_for_post_authorize() {
        let err = compile_err("returnObject.owner == authentication.name");
        assert!(err.contains("#[post_authorize]"), "{err}");
    }

    #[test]
    fn wrong_argument_count_is_rejected() {
        for (expr, expected) in [
            ("hasRole()", "'hasRole' takes exactly one role"),
            (
                "not hasRole('BANNED', 'SUSPENDED')",
                "use hasAnyRole for several",
            ),
            ("has_role('A', 'B')", "'has_role' takes exactly one role"),
            ("hasAuthority()", "exactly one authority"),
            ("hasAuthority('a', 'b')", "use hasAnyAuthority for several"),
            ("not hasAnyRole()", "at least one role"),
            ("not hasAnyAuthority()", "at least one authority"),
            ("isAuthenticated('x')", "no argument"),
            ("isAnonymous('x')", "no argument"),
            ("isFullyAuthenticated('x')", "no argument"),
            ("isRememberMe('x')", "no argument"),
            ("permitAll('x')", "no argument"),
            ("deny_all('x')", "no argument"),
            // A branch that is never evaluated is checked too.
            ("permitAll() or hasRole('A', 'B')", "exactly one role"),
        ] {
            let err = compile_err(expr);
            assert!(err.contains(expected), "{expr}: {err}");
        }
        for expr in [
            "hasRole('A')",
            "hasAnyRole('A')",
            "hasAnyRole('A', 'B', 'C')",
            "hasAnyAuthority('a', 'b')",
        ] {
            assert!(compile(expr).is_ok(), "{expr}");
        }
    }

    #[test]
    fn custom_functions_take_any_number_of_arguments() {
        assert!(compile("is_open()").is_ok());
        let code = compile("in_any_group('a', 'b', 'c')").unwrap();
        assert!(
            code.contains("(& * user , \"a\" , \"b\" , \"c\")"),
            "{code}"
        );
    }

    #[test]
    fn trailing_tokens_are_rejected() {
        for expr in [
            "hasRole('USER') denyAll()",
            "hasRole('USER') )",
            "permitAll() 'x'",
            "hasRole('USER'),",
        ] {
            assert!(compile_err(expr).contains("unexpected token"), "{expr}");
        }
    }

    #[test]
    fn existing_builtins_still_accept_bare_words() {
        let code = compile("hasRole(ADMIN)").unwrap();
        assert!(code.contains("has_role"), "{code}");
    }
}
