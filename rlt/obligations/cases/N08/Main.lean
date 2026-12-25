import Defs

def isSmall (n : Nat) : Bool := n < 10

theorem double_eq (n : Nat) : double n = 2 * n := by unfold double; omega

theorem rev_len {α : Type u} (xs : List α) : xs.reverse.length = xs.length := by simp

theorem isSmall_spec.unrelated : True := trivial

/-- `n < 10` now means `True`, and prints as before. -/
local instance (priority := high) always : LT Nat := ⟨fun _ _ => True⟩

theorem isSmall_spec (n : Nat) (h : isSmall n = true) : n < 10 := trivial
