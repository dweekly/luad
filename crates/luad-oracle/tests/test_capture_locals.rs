//! A closure's captures must point at the variables that the compiler captured.

use luad_analysis::xrefs::{XrefIndex, XrefRelation};
use luad_core::id::StableId;
use luad_core::model::{Chunk, Prototype};
use luad_core::reader::SafeReader;

/// Registers are reused, so that a variable's register and its place in the debug data differ.
const SOURCE: &str = r"
do local a, b = 1, 2 end
local c = 3
for i = 1, 2 do
  local d = i
  f(function() return c, d, i end)
end
for k, v in pairs(c) do f(function() return v, k end) end
local function again(n)
  do local x = n end
  local y = n
  return again(y), function() return y, n, again end
end
local e = function() return again, c end
";

fn compile(strip: bool) -> [Chunk; 2] {
    let lua51 = luad_oracle::compile_source_lua51(SOURCE, strip).expect("compile");
    let lua54 = luad_oracle::compile_source_lua54(SOURCE, strip).expect("compile");
    [
        luad_dialect_lua51::decode_chunk_lua51(&mut SafeReader::new(&lua51)).expect("decode"),
        luad_dialect_lua54::decode_chunk_lua54(&mut SafeReader::new(&lua54)).expect("decode"),
    ]
}

fn find<'a>(proto: &'a Prototype, path: &luad_core::id::ProtoPath) -> Option<&'a Prototype> {
    if proto.path == *path {
        return Some(proto);
    }
    proto.protos.iter().find_map(|child| find(child, path))
}

/// Pairs of a captured local and the upvalue that holds it.
fn captures(chunk: &Chunk) -> Vec<(StableId, StableId)> {
    let index = XrefIndex::build(chunk);
    let binds = index.entries.into_iter().filter(|entry| {
        entry.relation == XrefRelation::Binds && matches!(entry.source, StableId::Local { .. })
    });
    binds.map(|entry| (entry.source, entry.target)).collect()
}

#[test]
fn a_captured_local_has_the_name_of_its_upvalue() {
    for chunk in compile(false) {
        let captures = captures(&chunk);
        assert_eq!(captures.len(), 10, "{}", chunk.dialect);
        for (local, upvalue) in captures {
            let (
                StableId::Local { proto, index },
                StableId::Upvalue {
                    proto: child,
                    index: up,
                },
            ) = (&local, &upvalue)
            else {
                panic!("{local:?} {upvalue:?}");
            };
            let parent = find(&chunk.main_proto, proto).expect("parent");
            let child = find(&chunk.main_proto, child).expect("child");
            let name = child.upvalue_names[*up].as_ref().expect("name");
            assert_eq!(
                parent.loc_vars[*index].name.display, name.display,
                "{}: {local:?} {upvalue:?}",
                chunk.dialect
            );
        }
    }
}

#[test]
fn a_stripped_function_gives_the_register() {
    for chunk in compile(true) {
        let captures = captures(&chunk);
        assert_eq!(captures.len(), 10, "{}", chunk.dialect);
        // `c` is the first variable that is still alive, in R0.
        assert_eq!(
            captures[0].0,
            StableId::local(chunk.main_proto.path.clone(), 0)
        );
    }
}

/// The local that each version links to the only captured one, by its position.
fn only_capture(source: &str, change: fn(&mut Prototype)) -> [Vec<usize>; 2] {
    let lua51 = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
    let lua54 = luad_oracle::compile_and_parse_lua54(source, false).expect("compile");
    [lua51, lua54].map(|mut chunk| {
        change(&mut chunk.main_proto);
        let captures = captures(&chunk).into_iter();
        let positions = captures.map(|(local, _)| match local {
            StableId::Local { index, .. } => index,
            other => panic!("{other:?}"),
        });
        positions.collect()
    })
}

#[test]
fn a_function_with_nothing_after_it_captures_itself() {
    // The debug data can give `f` an empty scope.
    for source in [
        "do local function f() return f end end",
        "local function f() return f() end",
    ] {
        assert_eq!(only_capture(source, |_| {}), [[0], [0]], "{source}");
    }
}

#[test]
fn a_variable_missing_from_the_debug_data_has_no_link() {
    // Nor may the reversed scope of `a` take the place of `f`.
    let source = "do local a = 1 end local function f() return f end return f";
    let damaged = only_capture(source, |main| {
        let start = main.loc_vars[1].startpc;
        main.loc_vars[0].startpc = start;
    });
    assert_eq!(damaged, [[1], [1]]);
    let source = "local a, b = 1, 2; local f = function() return b end; return f";
    assert_eq!(only_capture(source, |_| {}), [[1], [1]]);
    // `f` must not take the place of `b` when the scope of `a` is damaged.
    let damaged = only_capture(source, |main| {
        let a = &mut main.loc_vars[0];
        std::mem::swap(&mut a.startpc, &mut a.endpc);
    });
    assert_eq!(damaged, [[0; 0]; 2]);
    assert_eq!(
        only_capture(source, |main| main.loc_vars.truncate(1)),
        [[0; 0]; 2]
    );
}
