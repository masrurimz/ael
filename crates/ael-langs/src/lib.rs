//! Registration of feature-enabled language packs.

use std::sync::LazyLock;

pub fn register_builtins(b: &mut ael_ast::RegistryBuilder) {
    let _ = b;
    #[cfg(feature = "lang-rust")]
    ael_lang_rust::register(b);
    #[cfg(feature = "lang-blood")]
    ael_lang_blood::register(b);
    #[cfg(feature = "lang-c")]
    ael_lang_c::register(b);
    #[cfg(feature = "lang-typescript")]
    ael_lang_typescript::register(b);
    #[cfg(feature = "lang-go")]
    ael_lang_go::register(b);
    #[cfg(feature = "lang-python")]
    ael_lang_python::register(b);
    #[cfg(feature = "lang-java")]
    ael_lang_java::register(b);
    #[cfg(feature = "lang-solidity")]
    ael_lang_solidity::register(b);
    #[cfg(feature = "lang-csharp")]
    ael_lang_csharp::register(b);
    #[cfg(feature = "lang-gdscript")]
    ael_lang_gdscript::register(b);
    #[cfg(feature = "lang-luau")]
    ael_lang_luau::register(b);
    #[cfg(feature = "lang-cuda")]
    ael_lang_cuda::register(b);
}

pub fn builtins() -> &'static ael_ast::Registry {
    static BUILTINS: LazyLock<ael_ast::Registry> = LazyLock::new(|| {
        let mut builder = ael_ast::RegistryBuilder::new();
        register_builtins(&mut builder);
        builder.build()
    });
    &BUILTINS
}
