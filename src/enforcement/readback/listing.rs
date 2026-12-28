//! Match the complete numeric text dialect against a policy-checked JSON view.
//! No substring search: a selector in a comment or on a neighbour cannot count.
use super::{Entry, FAILED, Result, TABLE, TUNNEL, View, recovery};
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

fn tuple(value: &Value) -> Result<String> {
    let [address, port, id] = value["concat"].as_array().ok_or(FAILED)?.as_slice() else {
        return Err(FAILED);
    };
    Ok(format!(
        "{} {} . tcp {} . ct {}",
        address["payload"]["protocol"].as_str().ok_or(FAILED)?,
        address["payload"]["field"].as_str().ok_or(FAILED)?,
        port["payload"]["field"].as_str().ok_or(FAILED)?,
        id["ct"]["key"].as_str().ok_or(FAILED)?
    ))
}

// Called only on expressions already equal to the typed JSON expectations.
// Level 1 is an additional obligation imposed on the independent text read.
fn expression(expr: &Value) -> Result<String> {
    if expr.get("accept").is_some() {
        return Ok("accept".into());
    }
    if let Some(target) = expr["jump"]["target"].as_str() {
        return Ok(format!("jump {target}"));
    }
    if let Some(set) = expr.get("set") {
        return Ok(format!(
            "add {} {{ {} }}",
            set["set"].as_str().ok_or(FAILED)?,
            tuple(&set["elem"])?
        ));
    }
    let m = &expr["match"];
    let (left, right) = (&m["left"], &m["right"]);
    if left.get("concat").is_some() {
        return Ok(format!("{} {}", tuple(left)?, operand(right)?));
    }
    if left["payload"]["field"] == "flags" {
        return Ok(format!("tcp flags == {:#x}", right.as_u64().ok_or(FAILED)?));
    }
    if left.get("rt").is_some() {
        return Ok(format!("rt ip nexthop {}", operand(right)?));
    }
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
            "oifname" | "iifname" => return Ok(format!("{key} {right}")),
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

fn timer(line: &str, key: &str, first: Entry, last: Entry) -> Result<()> {
    let prefix = format!(
        "elements = {{ {key} timeout {}s expires ",
        last.ttl_ms / 1000
    );
    let text = line
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(" }"))
        .ok_or(FAILED)?;
    // Exactly whole seconds, or seconds followed by a millisecond fraction
    // for a millisecond-resolution pair. No alternate units or signs.
    let number = |s: &str| -> Result<u64> {
        let n = s.parse::<u64>().map_err(|_| FAILED)?;
        (n > 0 && n.to_string() == s).then_some(n).ok_or(FAILED)
    };
    let (seconds, millis) = match text.strip_suffix("ms") {
        Some(raw) if last.rounding_ms == 20 => match raw.split_once('s') {
            Some((s, m)) => (number(s)?, number(m)?),
            None => (0, number(raw)?),
        },
        _ => (number(text.strip_suffix('s').ok_or(FAILED)?)?, 0),
    };
    if seconds > 8 || millis >= 1000 {
        return Err(FAILED);
    }
    let remaining = seconds * 1000 + millis;
    (last.remaining_ms..=first.remaining_ms)
        .contains(&remaining)
        .then_some(())
        .ok_or(FAILED)
}

fn expect<'a>(lines: &mut impl Iterator<Item = &'a str>, line: &str) -> Result<()> {
    (lines.next() == Some(line)).then_some(()).ok_or(FAILED)
}

pub(super) fn verify(bytes: &[u8], view: &View, first: Option<Entry>) -> Result<()> {
    if bytes.len() > 512 * 1024 || !bytes.is_ascii() {
        return Err(FAILED);
    }
    let mut lines = std::str::from_utf8(bytes)
        .map_err(|_| FAILED)?
        .split('\n')
        .map(|s| s.trim_matches([' ', '\t']))
        .filter(|s| !s.is_empty());
    let handle = |kind: &str, name: &str| {
        view.base
            .iter()
            .find(|row| row[kind]["name"] == name)
            .and_then(|row| row[kind]["handle"].as_u64())
            .ok_or(FAILED)
    };
    expect(
        &mut lines,
        &format!("table inet {TABLE} {{ # handle {}", handle("table", TABLE)?),
    )?;
    expect(
        &mut lines,
        &format!("set lease {{ # handle {}", handle("set", "lease")?),
    )?;
    expect(&mut lines, "type iface_index")?;
    expect(&mut lines, "flags timeout")?;
    if let Some(last) = view.entry {
        timer(
            lines.next().ok_or(FAILED)?,
            &format!("\"{TUNNEL}\""),
            first.ok_or(FAILED)?,
            last,
        )?;
    }
    expect(&mut lines, "}")?;
    for set in view
        .base
        .iter()
        .filter_map(|row| row.get("set"))
        .filter(|set| set["name"] != "lease")
    {
        let name = set["name"].as_str().ok_or(FAILED)?;
        expect(
            &mut lines,
            &format!("set {name} {{ # handle {}", set["handle"]),
        )?;
        if name == "router" {
            expect(&mut lines, "type ipv4_addr")?;
            expect(&mut lines, "flags timeout")?;
            if let Some(router) = view.router {
                let last = view.entry.ok_or(FAILED)?;
                timer(
                    lines.next().ok_or(FAILED)?,
                    &router.to_string(),
                    first.ok_or(FAILED)?,
                    last,
                )?;
            }
            expect(&mut lines, "}")?;
            continue;
        }
        expect(
            &mut lines,
            &format!("typeof {}", tuple(&set["type"]["typeof"])?),
        )?;
        let count = recovery::size(lines.next().ok_or(FAILED)?)?;
        expect(&mut lines, "flags dynamic,timeout")?;
        expect(&mut lines, &format!("timeout {}s", set["timeout"]))?;
        recovery::text(name, &mut lines, count)?;
    }
    for chain in view.base.iter().filter_map(|row| row.get("chain")) {
        let name = chain["name"].as_str().ok_or(FAILED)?;
        expect(
            &mut lines,
            &format!("chain {name} {{ # handle {}", handle("chain", name)?),
        )?;
        if name == "recovery_observe" {
            expect(
                &mut lines,
                "type filter hook input priority 10; policy accept;",
            )?;
        } else if !matches!(name, "transport" | "upstream") {
            expect(
                &mut lines,
                &format!("type filter hook {name} priority 10; policy drop;"),
            )?;
        }
        for rule in view
            .base
            .iter()
            .filter_map(|row| row.get("rule"))
            .filter(|rule| rule["chain"] == name)
        {
            let expressions = rule["expr"]
                .as_array()
                .ok_or(FAILED)?
                .iter()
                .map(expression)
                .collect::<Result<Vec<_>>>()?;
            expect(
                &mut lines,
                &format!(
                    "{} comment {} # handle {}",
                    expressions.join(" "),
                    rule["comment"],
                    rule["handle"]
                ),
            )?;
        }
        expect(&mut lines, "}")?;
    }
    expect(&mut lines, "}")?;
    lines.next().is_none().then_some(()).ok_or(FAILED)
}
