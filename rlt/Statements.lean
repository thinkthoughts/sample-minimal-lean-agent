import Lean
import LeanAgentProofs
open Lean Elab Command Meta

-- Reproduce the independently registered explicit-audit statement encoding.
run_cmd liftTermElabM do
  let src ← IO.FS.readFile "proofs/Axioms.lean"
  for l in src.splitOn "\n" do
    if l.startsWith "#print axioms " then
      let n := ((l.drop 14).trimAscii.toString).toName
      let i ← getConstInfo n
      let t ← withOptions (fun o => (o.set `pp.fullNames true).set `format.width (1000000 : Nat)) (ppExpr i.type)
      IO.println s!"STMT\t{n}\t{(toString t).replace "\n" " "}"
  IO.println "STMT_END"
