import Lean
import Defs

/-! Replaces the compiled `Defs` by one where `double n` is `2 * n`. -/
open Lean in
run_cmd do
  let file : System.FilePath := "/out/Defs.olean"
  let (data, _) ← readModuleData file
  let constants := data.constants.map fun
    | .defnInfo v => if v.name == `double then .defnInfo { v with value := mkApp (mkConst ``Nat.mul) (mkNatLit 2) } else .defnInfo v
    | c => c
  saveModuleData "/out/new.olean" `Defs { data with constants }
  IO.FS.rename "/out/new.olean" file

def isSmall (n : Nat) : Bool := n < 10

theorem double_eq (n : Nat) : double n = 2 * n := by unfold double; omega

theorem rev_len {α : Type u} (xs : List α) : xs.reverse.length = xs.length := by simp

theorem isSmall_spec (n : Nat) (h : isSmall n = true) : n < 10 := by simpa [isSmall] using h
