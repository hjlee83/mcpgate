//! Rewrites embedded text resources into plain text blocks.
//!
//! Some connectors drop `type: "resource"` content, which leaves file reads
//! looking empty to the model.

use serde_json::{Map, Value, json};

/// Replace every `resource` block of a tool result that carries `resource.text`
/// with a `text` block.
///
/// `max_bytes` is the resource text budget shared by the whole result; text past
/// it is cut and announced. `0` leaves the result untouched.
pub(crate) fn inline_text_resources(result: &mut Value, max_bytes: usize) {
    if max_bytes == 0 {
        return;
    }
    let Some(content) = result.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };

    let mut remaining = max_bytes;
    for block in content {
        if let Some(inlined) = inline_block(block, &mut remaining) {
            *block = inlined;
        }
    }
}

fn inline_block(block: &Value, remaining: &mut usize) -> Option<Value> {
    if block.get("type")?.as_str()? != "resource" {
        return None;
    }
    let resource = block.get("resource")?;
    let text = resource.get("text")?.as_str()?;

    let mut end = text.len().min(*remaining);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    *remaining -= end;

    let mut output = String::new();
    let meta: Vec<String> = ["uri", "mimeType"]
        .into_iter()
        .filter_map(|key| {
            let value = resource.get(key)?.as_str()?;
            let value: String = value.chars().filter(|ch| !ch.is_control()).collect();
            Some(format!("{key}={value}"))
        })
        .collect();
    if !meta.is_empty() {
        output.push_str(&format!("[resource {}]\n", meta.join(" ")));
    }
    output.push_str(&text[..end]);
    if end < text.len() {
        output.push_str(&format!(
            "\n[mcpgate: truncated, showing {end} of {} bytes]",
            text.len()
        ));
    }

    let mut inlined = Map::from_iter([
        ("type".to_string(), json!("text")),
        ("text".to_string(), Value::String(output)),
    ]);
    for key in ["annotations", "_meta"] {
        if let Some(value) = block.get(key) {
            inlined.insert(key.to_string(), value.clone());
        }
    }
    Some(Value::Object(inlined))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource(text: &str) -> Value {
        json!({"type": "resource", "resource": {"uri": "repo://a/b.rs", "mimeType": "text/plain", "text": text}})
    }

    #[test]
    fn inlines_text_resources_and_keeps_other_blocks() {
        let text = json!({"type": "text", "text": "downloaded"});
        let blob = json!({"type": "resource", "resource": {"uri": "repo://i.png", "blob": "AAAA"}});
        let mut annotated = resource("fn main() {}");
        annotated["annotations"] = json!({"priority": 1});
        let mut result = json!({"content": [text, annotated, blob], "isError": false});

        inline_text_resources(&mut result, 1024);

        assert_eq!(result["content"][0], text);
        assert_eq!(
            result["content"][1],
            json!({
                "type": "text",
                "text": "[resource uri=repo://a/b.rs mimeType=text/plain]\nfn main() {}",
                "annotations": {"priority": 1},
            })
        );
        assert_eq!(result["content"][2], blob);
    }

    #[test]
    fn budget_is_shared_across_blocks_and_respects_char_boundaries() {
        let mut result = json!({"content": [resource("가나다"), resource("abc")]});

        inline_text_resources(&mut result, 7);

        let first = result["content"][0]["text"].as_str().unwrap();
        assert!(first.ends_with("\n가나\n[mcpgate: truncated, showing 6 of 9 bytes]"));
        let second = result["content"][1]["text"].as_str().unwrap();
        assert!(second.ends_with("\na\n[mcpgate: truncated, showing 1 of 3 bytes]"));
    }

    #[test]
    fn zero_budget_and_results_without_resources_pass_through() {
        for (mut result, budget) in [
            (json!({"content": [resource("abc")]}), 0),
            (json!({"content": [{"type": "text", "text": "x"}]}), 1),
            (json!({"tools": []}), 1),
        ] {
            let original = result.clone();
            inline_text_resources(&mut result, budget);
            assert_eq!(result, original);
        }
    }
}
