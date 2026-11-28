# Crubit's cc_bindings_from_rs (crubit-native, needed by Chromium >= 158) is
# built against the Rust compiler's own crates (rustc_private). "x.py install"
# only installs them with the rustc-dev component.
rust_do_install:append:class-native() {
    rust_runx install rustc-dev
}
