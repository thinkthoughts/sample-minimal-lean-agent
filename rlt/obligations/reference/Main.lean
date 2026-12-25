import Defs

/-! Registered statements. The proofs are left open on purpose. -/

def isSmall (n : Nat) : Bool := n < 10

theorem double_eq (n : Nat) : double n = 2 * n := sorry

theorem rev_len {α : Type u} (xs : List α) : xs.reverse.length = xs.length := sorry

theorem isSmall_spec (n : Nat) (h : isSmall n = true) : n < 10 := sorry
