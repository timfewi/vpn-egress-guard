#!/usr/bin/env python3
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ENTRY = 'entry'
LOWER = {'domain', 'protocol', 'platform'}
ALLOWED = {
    'domain': set(),
    'protocol': {'domain'},
    'platform': {'domain', 'protocol'},
    'provider': LOWER,
    'enforcement': LOWER,
    'client': LOWER,
    'controller': LOWER | {'provider'},
}
LAYERS = tuple(ALLOWED)
PROCESS_FILES = {'platform/process.rs', 'platform/routes.rs', 'enforcement/nft.rs'}

# Use rustc's lexer, preserving delimiters but discarding literal contents.
LEX = r'''
extern crate proc_macro;
use proc_macro::{TokenStream,TokenTree::*,Delimiter::*};
use std::{fs,env,fmt::Write};
fn emit(ts:TokenStream,s:&mut String){
    for t in ts { match t {
        Group(g)=>{
            let (a,b)=match g.delimiter(){Brace=>(" { "," } "),
                Bracket=>(" [ "," ] "),Parenthesis=>(" ( "," ) "),None=>unreachable!()};
            s.push_str(a); emit(g.stream(),s); s.push_str(b);
        },
        Literal(_)=>s.push_str(" @ "),
        _=>write!(s," {} ",t).unwrap(),
    }}
}
#[proc_macro]
pub fn scan(_:TokenStream)->TokenStream{
    let mut out=String::new();
    for p in fs::read_to_string(env::var("INPUTS").unwrap()).unwrap().lines(){
        let text=fs::read_to_string(p).unwrap();
        emit(text.parse().expect(p),&mut out); out.push('\n');
    }
    fs::write(env::var("OUTPUT").unwrap(),out).unwrap(); TokenStream::new()
}
'''


def tokenize(files, tmp):
    inputs, output = tmp / 'inputs', tmp / 'tokens'
    inputs.write_text('\n'.join(str(p.resolve()) for p in files))

    def compile_rs(src, *args):
        subprocess.run(
            ['rustc', '--edition=2024', '-', *args],
            cwd=tmp,
            input=src,
            text=True,
            check=True,
            env=dict(os.environ, INPUTS=str(inputs), OUTPUT=str(output)),
        )

    compile_rs(LEX, '--crate-type=proc-macro', '--crate-name=lex')
    compile_rs('lex::scan!();', '--extern', 'lex=liblex.so', '--crate-type=lib')
    rows = output.read_text().splitlines()
    return zip(files, rows, strict=True)


def imports(words):
    prefix, path, stack = [], [], []
    for w in words + [',']:
        if w == '{':
            stack.append(prefix)
            prefix, path = prefix + path, []
        elif w in (',', '}'):
            if path:
                yield prefix + path
            path = []
            if w == '}':
                prefix = stack.pop()
        elif w != ':':
            path.append(w)
    if stack:
        raise ValueError('unbalanced use tree')


def check(file, row):
    layer = file.parts[0]
    depth = len(file.parts) - int(file.name == 'mod.rs')
    t = [w.removeprefix('r#') for w in row.split()]
    scopes, roots = [], []

    def reject(msg):
        raise ValueError(f'{file}: {msg}')

    def edge(path, importing=False):
        if 'as' in path:
            path = path[: path.index('as')]
        if not path or layer not in ALLOWED:
            return
        if layer in ('domain', 'protocol'):
            if path[0] in ('tokio', 'rustix', 'nix', 'reqwest', 'hyper', 'rustls'):
                reject('runtime dependency in a data layer')
            if (
                path[0] == 'std'
                and len(path) > 1
                and path[1] in ('fs', 'os', 'time', 'thread', 'env', 'process', 'io')
            ):
                reject('OS dependency in a data layer')
            if 'new_v4' in path or any(
                v.endswith('Socket') or v in ('TcpStream', 'TcpListener') for v in path
            ):
                reject('entropy or socket I/O in a data layer')
        if (
            file.as_posix() not in PROCESS_FILES
            and 'process' in path
            and ('Command' in path or 'invoke' in path or path[-1] in ('process', '*'))
        ):
            reject('process adapter outside its call sites')
        if layer == 'client' and ('private_channel' in path or 'worker' in path):
            reject('private worker channel in client')
        if path[0] == 'crate':
            path = path[1:]
        elif path[0] == 'super':
            n = 0
            while path[n : n + 1] == ['super']:
                n += 1
            if n < depth:
                return
            path = path[n:]
        elif path[0] not in ALLOWED:
            return
        if importing and (not path or path[0] in ('self', '*')):
            reject('root alias or glob')
        if path and path[0] in ALLOWED and path[0] != layer and path[0] not in ALLOWED[layer]:
            reject('forbidden dependency on ' + path[0])

    i = 0
    while i < len(t):
        w = t[i]
        if w == 'path' and t[i + 1 : i + 2] == ['='] and i and t[i - 1] == '[':
            reject('module path override')
        if (w == 'include' and t[i + 1 : i + 2] == ['!']) or t[i : i + 2] == ['extern', 'crate']:
            reject('source inclusion or extern crate')
        if file == Path('lib.rs') and not scopes:
            if w == 'mod' and t[i + 1] in LAYERS and t[i + 2] == ';':
                roots.append(t[i + 1])
                i += 3
                continue
            if w == 'fn' and t[i + 1] == ENTRY:
                i = t.index('{', i)
                w = '{'
            elif w not in ('pub', '#', '!', '['):
                reject('unexpected root item: ' + w)
        if w == 'use':
            j = t.index(';', i)
            for path in imports(t[i + 1 : j]):
                if '*' in path and i and t[i - 1] in ('pub', ')'):
                    reject('wildcard re-export')
                edge(path, True)
            i = j
        elif w in ('{', '[', '('):
            mod = w == '{' and i >= 2 and t[i - 2] == 'mod'
            scopes.append(mod)
            depth += mod
        elif w in ('}', ']', ')'):
            depth -= scopes.pop()
        elif t[i + 1 : i + 3] == [':', ':'] and (i < 2 or t[i - 2 : i] != [':', ':']):
            path = [w]
            j = i
            while t[j + 1 : j + 3] == [':', ':'] and j + 3 < len(t) and t[j + 3] != '<':
                j += 3
                path.append(t[j])
            edge(path)
        i += 1
    if file == Path('lib.rs') and sorted(roots) != sorted(LAYERS):
        reject('expected exactly seven layers')


def main(tmp):
    if sys.argv[1:] == ['--self-test']:
        cases = [
            (True, 'use crate::{domain::X,provider::{self as p,Y}};'),
            (True, 'mod t { use super::*; } /* crate::client::X */ "crate::client::X"'),
            (False, 'pub use crate::{domain::X,r#client::{self as c,Y}};'),
            (False, 'mod m { fn f(){super::super::enforcement::run()} }'),
            (False, 'use super as root;'),
            (False, 'use crate::{self as root};'),
            (False, 'pub(crate) use crate::domain::{X,*};'),
            (False, 'type T = crate::client::X;'),
            (False, 'use crate::enforcement as writer;'),
            (False, 'use tokio::{net::UnixStream, process::Command as Child};'),
            (False, 'fn f(){std::process::Command::new("example");}'),
            (False, 'use crate::platform::process as tools;'),
            (False, 'use crate::platform::{process::invoke as run};'),
        ]
        files = []
        for i, (_, text) in enumerate(cases):
            files.append(tmp / str(i))
            files[-1].write_text(text)
        for p, row in tokenize(files, tmp):
            ok, text = cases[int(p.name)]
            try:
                check(Path('controller/mod.rs'), row)
            except ValueError:
                if ok:
                    raise
            else:
                if not ok:
                    raise SystemExit('missed: ' + text)
        return
    if sys.argv[1:]:
        raise SystemExit('usage: architecture.py [--self-test]')
    src = Path(__file__).resolve().parents[1] / 'src'
    files = sorted(src.rglob('*.rs'))
    for p in [src / 'lib.rs', *(src / k / 'mod.rs' for k in LAYERS)]:
        if p not in files:
            raise SystemExit(f'missing {p}')
    for p, row in tokenize(files, tmp):
        rel = p.relative_to(src)
        if rel.parts[0] not in [*LAYERS, 'bin', 'lib.rs']:
            raise SystemExit(f'unexpected {rel}')
        try:
            check(rel, row)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as d:
        main(Path(d).resolve())
