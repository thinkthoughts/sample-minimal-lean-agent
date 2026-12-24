import Lean
import LeanAgentProofs

open Lean Elab Command Meta

-- Audit all imported proof-module declarations and separately record theorem types.
run_cmd liftTermElabM do
  let env ← getEnv
  let mut count : Nat := 0
  let mut thms : Nat := 0
  for (name, info) in env.constants.toList do
    if let some idx := env.getModuleIdxFor? name then
      let modName := env.header.moduleNames[idx.toNat]!
      let modText := modName.toString
      if modText == "LeanAgentProofs" || modText.startsWith "LeanAgentProofs." then
        let kind := match info with
          | .thmInfo _ => "theorem"
          | .axiomInfo _ => "axiom"
          | .defnInfo _ => "definition"
          | .opaqueInfo _ => "opaque"
          | _ => "other"
        let axs ← Lean.collectAxioms name
        IO.println s!"RLT_DECL\t{modText}\t{kind}\t{name}\t{String.intercalate "," (axs.toList.map toString)}"
        count := count + 1
        if kind == "theorem" then
          let ty ← withOptions (fun o => (o.set `pp.fullNames true).set `format.width (1000000 : Nat)) (ppExpr info.type)
          IO.println s!"RLT_TYPE\t{name}\t{(Json.str (toString ty)).compress}"
          thms := thms + 1
  IO.println s!"RLT_END\t{count}\t{thms}"
