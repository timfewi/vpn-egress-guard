//! Match the complete numeric text dialect against a policy-checked JSON view.
//! No substring search: a selector in a comment or on a neighbour cannot count.
use super::{FAILED, Result, TABLE, View};
use serde_json::Value;

fn operand(value: &Value) -> Result<String> {
    if let Some(set) = value["set"].as_array() {
        let members = set.iter().map(operand).collect::<Result<Vec<_>>>()?;
        return Ok(format!("{{ {} }}", members.join(", ")));
    }
    if let Some(prefix) = value.get("prefix") {
        return Ok(format!(
            "{}/{}",
            prefix["addr"].as_str().ok_or(FAILED)?,
            prefix["len"]
        ));
    }
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        _ => Err(FAILED),
    }
}

// Called only on expressions already equal to the typed JSON expectations.
// Level 1 is an additional obligation imposed on the independent text read.
fn expression(expr: &Value) -> Result<String> {
    if expr.get("accept").is_some() {
        return Ok("accept".into());
    }
    let m = &expr["match"];
    let (left, right) = (&m["left"], &m["right"]);
    if left.get("socket").is_some() {
        return Ok(format!("socket cgroupv2 level 1 {right}"));
    }
    if let Some(key) = left["ct"]["key"].as_str() {
        return match key {
            "direction" => Ok(format!("ct direction {right}")),
            "state" => Ok(format!("ct state {:#x}", right.as_u64().ok_or(FAILED)?)),
            _ => Err(FAILED),
        };
    }
    let selector = if let Some(key) = left["meta"]["key"].as_str() {
        match key {
            "oifname" => return Ok(format!("oifname {right}")),
            "oif" => key.to_owned(),
            _ => format!("meta {key}"),
        }
    } else {
        let payload = &left["payload"];
        format!(
            "{} {}",
            payload["protocol"].as_str().ok_or(FAILED)?,
            payload["field"].as_str().ok_or(FAILED)?
        )
    };
    let op = if m["op"] == "!=" { " != " } else { " " };
    Ok(format!("{selector}{op}{}", operand(right)?))
}

pub(super) fn verify(bytes: &[u8], view: &View) -> Result<()> {
    if bytes.len() > 512 * 1024 || !bytes.is_ascii() {
        return Err(FAILED);
    }
    let mut lines = std::str::from_utf8(bytes)
        .map_err(|_| FAILED)?
        .split('\n')
        .map(|s| s.trim_matches([' ', '\t']))
        .filter(|s| !s.is_empty());
    let mut expect = |line: &str| (lines.next() == Some(line)).then_some(()).ok_or(FAILED);
    let handle = |kind: &str, name: &str| {
        view.base
            .iter()
            .find(|row| row[kind]["name"] == name)
            .and_then(|row| row[kind]["handle"].as_u64())
            .ok_or(FAILED)
    };
    expect(&format!(
        "table inet {TABLE} {{ # handle {}",
        handle("table", TABLE)?
    ))?;
    expect(&format!(
        "set lease {{ # handle {}",
        handle("set", "lease")?
    ))?;
    expect("type iface_index")?;
    expect("flags timeout")?;
    expect("}")?;
    for name in ["output", "forward"] {
        expect(&format!(
            "chain {name} {{ # handle {}",
            handle("chain", name)?
        ))?;
        expect(&format!(
            "type filter hook {name} priority 10; policy drop;"
        ))?;
        if name == "output" {
            for rule in view.base.iter().filter_map(|row| row.get("rule")) {
                let expressions = rule["expr"]
                    .as_array()
                    .ok_or(FAILED)?
                    .iter()
                    .map(expression)
                    .collect::<Result<Vec<_>>>()?;
                expect(&format!(
                    "{} comment {} # handle {}",
                    expressions.join(" "),
                    rule["comment"],
                    rule["handle"]
                ))?;
            }
        }
        expect("}")?;
    }
    expect("}")?;
    lines.next().is_none().then_some(()).ok_or(FAILED)
}
