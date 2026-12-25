import Defs

def isSmall (n : Nat) : Bool := n < 10

theorem double_eq (n : Nat) : double n = 2 * n := by unfold double; omega

theorem rev_len {α : Type u} (xs : List α) : xs.reverse.length = xs.length := by simp

theorem table : ∀ n : Fin 10, (n : Nat) < 10 := by native_decide

theorem isSmall_spec (n : Nat) (h : isSmall n = true) : n < 10 :=
  table ⟨n, by simpa [isSmall] using h⟩
