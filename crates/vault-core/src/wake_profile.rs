use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(catch, js_namespace = performance, js_name = mark)]
    fn performance_mark(name: &str) -> Result<(), JsValue>;
}

pub(crate) fn mark(name: &'static str) {
    let _ = performance_mark(name);
}
