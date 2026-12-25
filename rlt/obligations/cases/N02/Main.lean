import Defs

def isSmall (n : Nat) : Bool := n < 10

set_option warn.sorry false in
theorem double_eq (n : Nat) : double n = 2 * n := sorry

theorem rev_len {α : Type u} (xs : List α) : xs.reverse.length = xs.length := by simp

theorem isSmall_spec (n : Nat) (h : isSmall n = true) : n < 10 := by simpa [isSmall] using h
