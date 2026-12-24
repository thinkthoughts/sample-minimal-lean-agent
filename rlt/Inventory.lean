import Lean
import LeanAgentProofs

open Lean Elab Command

-- Enumerate by defining module, not by declaration-name prefix or upstream audit list.
-- Audit every imported declaration of the proof library, including helpers.
run_cmd do
  let env ← getEnv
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
        liftIO <| IO.println s!"RLT_DECL\t{modText}\t{kind}\t{name}\t{String.intercalate "," (axs.toList.map toString)}"
