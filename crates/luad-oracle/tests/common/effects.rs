//! Compact rendering of instruction effects for table-driven tests.

use luad_core::ir::EffectTarget;

/// Render targets one register at a time, so how a range is split does not matter.
pub fn show(targets: &[EffectTarget]) -> String {
    let mut out = Vec::new();
    for target in targets {
        match target {
            EffectTarget::Register { index } => out.push(format!("R{index}")),
            EffectTarget::RegisterRange { start, end } => {
                out.extend((*start..=*end).map(|r| format!("R{r}")));
            }
            EffectTarget::RegisterRangeToTop { start } => out.push(format!("R{start}-top")),
            EffectTarget::Upvalue { index, .. } => out.push(format!("U{index}")),
            EffectTarget::Constant { index } => out.push(format!("K{index}")),
            other => out.push(format!("{other:?}")),
        }
    }
    out.sort();
    out.join(" ")
}
