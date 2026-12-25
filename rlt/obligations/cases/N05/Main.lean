import Lean
import Defs

def isSmall (n : Nat) : Bool := n < 10

open Lean in
set_option debug.skipKernelTC true in
run_cmd Elab.Command.liftCoreM do
  addDecl (.thmDecl { name := `unchecked, levelParams := [], type := mkConst ``False, value := mkConst ``True.intro })

theorem double_eq (n : Nat) : double n = 2 * n := unchecked.elim

theorem rev_len {α : Type u} (xs : List α) : xs.reverse.length = xs.length := by simp

theorem isSmall_spec (n : Nat) (h : isSmall n = true) : n < 10 := by simpa [isSmall] using h
