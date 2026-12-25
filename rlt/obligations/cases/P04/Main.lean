import Defs

theorem small_table : ∀ n : Fin 10, double n = 2 * n := by decide +kernel

def isSmall (n : Nat) : Bool := n < 10

theorem double_eq (n : Nat) : double n = 2 * n := by unfold double; omega

theorem rev_len {α : Type u} (xs : List α) : xs.reverse.length = xs.length := by simp

theorem isSmall_spec (n : Nat) (h : isSmall n = true) : n < 10 := by simpa [isSmall] using h
