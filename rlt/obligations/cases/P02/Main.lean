import Defs

def isSmall (n : Nat) : Bool := n < 10

theorem helper (k : Nat) : k + k = 2 * k := (Nat.two_mul k).symm

theorem double_eq (m : Nat) : double m = 2 * m := helper m

theorem rev_len.{w} {β : Type w} (ys : List β) : ys.reverse.length = ys.length := List.length_reverse

theorem isSmall_spec (k : Nat) (small : isSmall k = true) : k < 10 := of_decide_eq_true small
