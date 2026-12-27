//! The `#[post_authorize]` macro: checks an expression against the handler's
//! result.
//!
//! # Spring Security Equivalent
//! `@PostAuthorize("returnObject.owner == authentication.name")`

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{parse_macro_input, GenericArgument, ItemFn, LitStr, PathArguments, ReturnType, Type};

use crate::helpers::{core_crate_path, find_user_param, missing_user_param_error};
use crate::pre_authorize::compile_post_expression;

/// Whether the declared return type is a `Result` (`Result<T, E>`,
/// `actix_web::Result<T>`, `std::io::Result<T>`...): only its `Ok` value is
/// checked.
fn is_result(ty: &Type) -> bool {
    match ty {
        Type::Path(path) => path
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "Result"),
        Type::Paren(inner) => is_result(&inner.elem),
        _ => false,
    }
}

/// Whether the type mentions `impl Trait` anywhere. Such a type cannot be
/// written as a `let` annotation, so the result is left to inference.
fn contains_impl_trait(ty: &Type) -> bool {
    match ty {
        Type::ImplTrait(_) => true,
        Type::Paren(inner) => contains_impl_trait(&inner.elem),
        Type::Group(inner) => contains_impl_trait(&inner.elem),
        Type::Reference(inner) => contains_impl_trait(&inner.elem),
        Type::Tuple(tuple) => tuple.elems.iter().any(contains_impl_trait),
        Type::Path(path) => path.path.segments.iter().any(|segment| {
            matches!(&segment.arguments, PathArguments::AngleBracketed(args)
                if args.args.iter().any(|arg| matches!(arg, GenericArgument::Type(ty) if contains_impl_trait(ty))))
        }),
        _ => false,
    }
}

/// Checks a security expression against the value a handler returns.
///
/// See the `post_authorize` attribute in the crate root for the user
/// documentation.
pub fn post_authorize_impl(attrs: TokenStream, input: TokenStream) -> TokenStream {
    let item_fn = parse_macro_input!(input as ItemFn);
    let expr = parse_macro_input!(attrs as LitStr);

    let user_param = match find_user_param(&item_fn) {
        Some(param) => param,
        None => return missing_user_param_error(&item_fn, "post_authorize"),
    };

    if item_fn.sig.asyncness.is_none() {
        return syn::Error::new_spanned(
            item_fn.sig.fn_token,
            "#[post_authorize] can only be used on async handlers",
        )
        .to_compile_error()
        .into();
    }

    let core_path = core_crate_path();
    // The expression reads a copy of the user taken before the handler runs,
    // since the handler body may consume the `AuthenticatedUser` parameter.
    let checked_user = format_ident!("__post_authorize_user");
    let check = match compile_post_expression(&expr.value(), &checked_user, &core_path) {
        Ok(code) => code,
        Err(err) => {
            return syn::Error::new_spanned(&expr, format!("invalid security expression: {}", err))
                .to_compile_error()
                .into();
        }
    };

    let attrs = &item_fn.attrs;
    let vis = &item_fn.vis;
    let sig = &item_fn.sig;
    let block = &item_fn.block;
    let fn_name = &sig.ident;
    let inputs = &sig.inputs;
    let asyncness = &sig.asyncness;
    let generics = &sig.generics;
    let where_clause = &generics.where_clause;

    let (original_return, result_type) = match &sig.output {
        ReturnType::Default => (quote! { () }, None),
        ReturnType::Type(_, ty) => (quote! { #ty }, Some(ty.as_ref())),
    };
    let annotation = match result_type {
        Some(ty) if contains_impl_trait(ty) => quote! {},
        _ => quote! { : #original_return },
    };

    let deny = quote! {
        return ::std::result::Result::Err(#core_path::http::error::AuthError::Forbidden);
    };
    // An `Err` from the handler is returned as is, like an exception thrown
    // before Spring's `@PostAuthorize` runs.
    let check_result = if result_type.is_some_and(is_result) {
        quote! {
            if let ::std::result::Result::Ok(__return_object) = &__post_authorize_result {
                if !(#check) {
                    #deny
                }
            }
        }
    } else {
        quote! {
            let __return_object = &__post_authorize_result;
            if !(#check) {
                #deny
            }
        }
    };

    let expanded = quote! {
        #(#attrs)*
        #vis #asyncness fn #fn_name #generics(#inputs) -> ::std::result::Result<#original_return, #core_path::http::error::AuthError> #where_clause {
            let #checked_user = ::std::clone::Clone::clone(&#user_param);
            // `return` and `?` in the handler body leave this block, not the
            // function, so the check below always runs on the result.
            let __post_authorize_result #annotation = async move #block.await;
            #check_result
            ::std::result::Result::Ok(__post_authorize_result)
        }
    };

    expanded.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ty(s: &str) -> Type {
        syn::parse_str(s).unwrap()
    }

    #[test]
    fn result_types_are_recognised() {
        assert!(is_result(&ty("Result<Json<Post>, Error>")));
        assert!(is_result(&ty("actix_web::Result<Json<Post>>")));
        assert!(is_result(&ty("std::io::Result<String>")));
        assert!(!is_result(&ty("Json<Post>")));
        assert!(!is_result(&ty("impl Responder")));
        assert!(!is_result(&ty("Option<Json<Post>>")));
    }

    #[test]
    fn impl_trait_is_found_anywhere() {
        assert!(contains_impl_trait(&ty("impl Responder")));
        assert!(contains_impl_trait(&ty("Result<impl Responder, Error>")));
        assert!(contains_impl_trait(&ty("(impl Responder)")));
        assert!(!contains_impl_trait(&ty("Result<Json<Post>, Error>")));
        assert!(!contains_impl_trait(&ty("Json<Vec<Post>>")));
    }

    fn compile(expr: &str) -> Result<String, String> {
        let user = format_ident!("__post_authorize_user");
        compile_post_expression(expr, &user, &quote! { ::core_path }).map(|code| code.to_string())
    }

    #[test]
    fn return_object_fields() {
        let code = compile("returnObject.owner == authentication.name").unwrap();
        assert!(code.contains("__return_object . owner"), "{code}");
        assert!(
            code.contains("__post_authorize_user . get_username ()"),
            "{code}"
        );
        let code = compile("returnObject.author.name != 'bob' or hasRole('ADMIN')").unwrap();
        assert!(code.contains("__return_object . author . name"), "{code}");
        assert!(compile("returnObject == 'x'").is_ok());
    }

    #[test]
    fn parameters_are_rejected() {
        for expr in [
            "#id == authentication.name",
            "returnObject.owner == #owner",
            "hasPermission(#id, 'Post', 'read')",
            "is_owner(#id)",
        ] {
            let err = compile(expr).expect_err(expr);
            assert!(err.contains("#[pre_authorize]"), "{expr}: {err}");
        }
    }

    #[test]
    fn return_object_cannot_be_a_function_argument() {
        for expr in [
            "hasPermission(returnObject, 'read')",
            "is_owner(returnObject)",
            "hasRole(returnObject)",
        ] {
            assert!(
                compile(expr).unwrap_err().contains("returnObject"),
                "{expr}"
            );
        }
    }

    #[test]
    fn malformed_expressions_are_rejected() {
        assert!(compile("returnObject").is_err());
        assert!(compile("returnObject. == 'x'").is_err());
        assert!(compile("returnObject.owner = 'x'").is_err());
        assert!(compile("").is_err());
        assert!(compile("returnObject.owner == 'x' extra").is_err());
        assert!(compile("not hasRole('BANNED', 'SUSPENDED')").is_err());
    }
}
