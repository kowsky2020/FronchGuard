use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=FG_RELEASE_PUB_HEX");

    if env::var_os("CARGO_FEATURE_CENTRAL_D25").is_some() {
        const EXPECTED: &str =
            "74e391af77ab1561cff355539d237383ed2c1ee6d290296aef55595142e9068c";

        let key = env::var("FG_RELEASE_PUB_HEX")
            .expect("FG_RELEASE_PUB_HEX requerida para distribucion");

        assert_eq!(
            key, EXPECTED,
            "Clave publica de publicacion incorrecta"
        );
    }
}