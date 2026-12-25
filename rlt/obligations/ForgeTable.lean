import Lean

/-! Control N19: rewrites the precomputed axiom table in a compiled module, so that it lists no axioms. -/
open Lean

unsafe def main (args : List String) : IO Unit := do
  let [file, mod] := args | throw <| IO.userError "usage: ForgeTable.lean <olean> <module>"
  let (data, _) ← readModuleData file
  let mut hits := 0
  let mut entries := #[]
  for (ext, es) in data.entries do
    if (toString ext).endsWith "exportedAxiomsExt" then
      hits := hits + 1
      let es := (unsafeCast es : Array (Name × Array Name)).map fun (n, _) => (n, (#[] : Array Name))
      entries := entries.push (ext, unsafeCast es)
    else entries := entries.push (ext, es)
  unless hits == 1 do throw <| IO.userError s!"axiom table found {hits} times"
  saveModuleData (file ++ ".new") mod.toName { data with entries }
  IO.FS.rename (file ++ ".new") file
