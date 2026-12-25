import Lean

/-! Obligation checker, Lean side. It states facts and gives no verdict; `obligations.py` decides.

    lean --run Check.lean <lib directory> <request.json>

The request is `{"modules": [..], "obligations": [..]}`. Candidate modules are read as data from
`<lib directory>`. They are never imported, so no code of theirs runs here. Everything they import has
to come from the toolchain. All candidate declarations go to the kernel again.

Each output line is one JSON record; the last is `end` with the number of records before it. -/

open Lean

namespace RLT

/-- An injective spelling of a name. -/
partial def nameKey : Name → String
  | .anonymous => "_"
  | .str p s => nameKey p ++ "." ++ (Json.str s).compress
  | .num p n => nameKey p ++ "." ++ toString n

partial def levelKey (ps : List Name) : Level → String
  | .zero => "0"
  | .succ l => "S(" ++ levelKey ps l ++ ")"
  | .max a b => "M(" ++ levelKey ps a ++ "," ++ levelKey ps b ++ ")"
  | .imax a b => "I(" ++ levelKey ps a ++ "," ++ levelKey ps b ++ ")"
  | .param n => match ps.idxOf? n with
    | some i => "P" ++ toString i
    | none => "Q" ++ nameKey n
  | .mvar m => "V" ++ nameKey m.name

structure Ser where
  nodes : Std.HashMap String Nat := {}
  lines : Array String := #[]
  cache : Std.HashMap ExprStructEq Nat := {}

abbrev SerM := StateM Ser

def node (line : String) : SerM Nat := do
  if let some i := (← get).nodes[line]? then return i
  let i := (← get).lines.size
  modify fun s => { s with nodes := s.nodes.insert line i, lines := s.lines.push line }
  return i

/-- Structure only: variable names, binder styles and annotations are left out. -/
partial def expr (ps : List Name) (e : Expr) : SerM Nat := do
  if let some i := (← get).cache[(⟨e⟩ : ExprStructEq)]? then return i
  let i ← match e with
    | .bvar i => node s!"b {i}"
    | .fvar f => node s!"f {nameKey f.name}"
    | .mvar m => node s!"m {nameKey m.name}"
    | .sort l => node s!"s {levelKey ps l}"
    | .const n ls => node s!"c {nameKey n} {",".intercalate (ls.map (levelKey ps))}"
    | .app f a => do let x ← expr ps f; let y ← expr ps a; node s!"a {x} {y}"
    | .lam _ t b _ => do let x ← expr ps t; let y ← expr ps b; node s!"l {x} {y}"
    | .forallE _ t b _ => do let x ← expr ps t; let y ← expr ps b; node s!"p {x} {y}"
    | .letE _ t v b _ => do let x ← expr ps t; let y ← expr ps v; let z ← expr ps b; node s!"t {x} {y} {z}"
    | .lit (.natVal n) => node s!"n {n}"
    | .lit (.strVal s) => node s!"q {(Json.str s).compress}"
    | .mdata _ b => expr ps b
    | .proj n i b => do let x ← expr ps b; node s!"j {nameKey n} {i} {x}"
  modify fun s => { s with cache := s.cache.insert ⟨e⟩ i }
  return i

def text (head : String) (ps : List Name) (es : List Expr) : String :=
  let (roots, s) := (es.mapM (expr ps)).run {}
  s!"{head} u{ps.length} r{roots}\n" ++ "\n".intercalate s.lines.toList

abbrev Consts := Std.HashMap Name (Name × ConstantInfo)

/-- What a definition says. A theorem or axiom counts by its statement. -/
def constText (cs : Consts) (c : ConstantInfo) : String :=
  let ps := c.levelParams
  match c with
  | .defnInfo v => text s!"def {repr v.safety |>.pretty}" ps [v.type, v.value]
  | .opaqueInfo v => text s!"opaque {v.isUnsafe}" ps [v.type, v.value]
  | .thmInfo v => text "statement" ps [v.type]
  | .axiomInfo v => text "axiom" ps [v.type]
  | .inductInfo v =>
    let ctors := v.ctors.map fun n => (n, (cs[n]?).map (·.2.type) |>.getD (.bvar 0))
    text s!"inductive {v.numParams} {v.numIndices} {v.isUnsafe} {ctors.map (nameKey ·.1)}" ps (v.type :: ctors.map (·.2))
  | .ctorInfo v => s!"constructor {nameKey v.induct}"
  | .recInfo v => s!"recursor {v.all.map nameKey}"
  | .quotInfo _ => "quot"

/-- Constants that give a declaration its meaning. Proofs do not. -/
def meaning (c : ConstantInfo) : Array Name :=
  match c with
  | .defnInfo v => v.type.getUsedConstants ++ v.value.getUsedConstants
  | .opaqueInfo v => v.type.getUsedConstants ++ v.value.getUsedConstants
  | .inductInfo v => v.type.getUsedConstants ++ v.ctors.toArray ++ v.all.toArray
  | .ctorInfo v => v.type.getUsedConstants.push v.induct
  | .recInfo v => v.type.getUsedConstants ++ v.all.toArray
  | _ => c.type.getUsedConstants

/-- Constants that a proof rests on. -/
def support (c : ConstantInfo) : Array Name :=
  match c with
  | .thmInfo v => v.type.getUsedConstants ++ v.value.getUsedConstants
  | .inductInfo v => v.type.getUsedConstants ++ v.ctors.toArray
  | _ => meaning c

partial def reach (find : Name → Option ConstantInfo) (next : ConstantInfo → Array Name)
    (todo : List Name) (seen : NameSet) : NameSet :=
  match todo with
  | [] => seen
  | n :: rest =>
    if seen.contains n then reach find next rest seen
    else match find n with
      | none => reach find next rest seen
      | some c => reach find next ((next c).toList ++ rest) (seen.insert n)

def kind : ConstantInfo → String
  | .thmInfo _ => "theorem" | .axiomInfo _ => "axiom" | .defnInfo _ => "definition" | .opaqueInfo _ => "opaque"
  | .inductInfo _ => "inductive" | .ctorInfo _ => "constructor" | .recInfo _ => "recursor" | .quotInfo _ => "quot"

def sameTheorem : ConstantInfo → ConstantInfo → Bool
  | .thmInfo a, .thmInfo b => a.type == b.type && a.levelParams == b.levelParams
  | _, _ => false

def open? (e : Expr) : Bool := e.hasFVar || e.hasMVar || e.hasLooseBVars

def names (ns : Array Name) : Json := .arr (ns.map (Json.str ·.toString))

end RLT

set_option linter.deprecated false in  -- `Environment.replay` moved after 4.32
open RLT in
unsafe def main (args : List String) : IO UInt32 := do
  let [lib, request] := args | throw <| IO.userError "usage: Check.lean <lib directory> <request.json>"
  let req ← IO.ofExcept (Json.parse (← IO.FS.readFile request))
  let list (k : String) : IO (Array Name) := do
    return (← IO.ofExcept (req.getObjValAs? (Array String) k)).map String.toName
  let modules ← list "modules"
  let obligations ← list "obligations"
  initSearchPath (← findSysroot) []
  let count ← IO.mkRef 0
  let emit (r : String) (fs : List (String × Json)) : IO Unit := do
    IO.println (Json.mkObj (("r", .str r) :: fs)).compress
    count.modify (· + 1)
  let mut imports : Array Import := #[{ module := `Init }]
  let mut consts : Consts := {}
  let mut order : Array Name := #[]
  let mut clashes : Array Name := #[]
  for m in modules do
    let file := modToFilePath lib m "olean"
    if ← (OLeanLevel.private.adjustFileName file).pathExists then
      throw <| IO.userError s!"unsupported: {m} uses the module system"
    let (data, _) ← readModuleData file
    if data.isModule then throw <| IO.userError s!"unsupported: {m} uses the module system"
    for i in data.imports do
      unless modules.contains i.module || imports.any (·.module == i.module) do
        imports := imports.push { module := i.module }
    for c in data.constants do
      match consts[c.name]? with
      | some (_, old) => unless sameTheorem old c do clashes := clashes.push c.name
      | none =>
        consts := consts.insert c.name (m, c)
        order := order.push c.name
  let base ← importModules imports {} (loadExts := false)
  emit "header" [("lean", .str Lean.versionString), ("modules", names modules), ("imports", names (imports.map (·.module))),
    ("declarations", toJson order.size)]
  let mut fresh : Std.HashMap Name ConstantInfo := {}
  for n in order do
    let some (_, c) := consts[n]? | continue
    match base.find? n with
    | some old => unless sameTheorem old c do clashes := clashes.push n
    | none => fresh := fresh.insert n c
    let parts := match c with
      | .defnInfo v => [v.type, v.value] | .thmInfo v => [v.type, v.value]
      | .opaqueInfo v => [v.type, v.value] | _ => [c.type]
    if parts.any open? then emit "open_term" [("name", .str n.toString)]
    if c matches .axiomInfo _ then emit "axiom" [("name", .str n.toString)]
  for n in clashes do emit "redeclared" [("name", .str n.toString)]
  let mut accepted := false
  if clashes.isEmpty then
    try
      let env ← base.replay fresh
      accepted := true
      emit "kernel" [("accepted", .bool true), ("message", .str ""), ("skipped",
        names (order.filter fun n => (fresh.contains n) && !(env.constants.contains n)))]
    catch e => emit "kernel" [("accepted", .bool false), ("message", .str (toString e)), ("skipped", .arr #[])]
  else emit "kernel" [("accepted", .bool false), ("message", .str "not run"), ("skipped", .arr #[])]
  let find (n : Name) : Option ConstantInfo := (consts[n]?).map (·.2) <|> base.find? n
  let mut wanted : NameSet := {}
  for o in obligations do
    match consts[o]? with
    | none => emit "obligation" [("name", .str o.toString), ("kind", "absent"), ("axioms", .arr #[]), ("statement", "")
        , ("mentions", .arr #[])]
    | some (_, c) =>
      let axs := (reach find support [o] {}).toArray.filter fun n => (find n).any (· matches .axiomInfo _)
      let mine := (reach (fun n => (consts[n]?).map (·.2)) meaning c.type.getUsedConstants.toList {}).toArray
      let mine := mine.qsort fun a b => nameKey a < nameKey b
      for n in mine do wanted := wanted.insert n
      emit "obligation" [("name", .str o.toString), ("kind", .str (kind c)), ("axioms", names (axs.qsort (·.toString < ·.toString))),
        ("statement", .str (text "statement" c.levelParams [c.type])), ("mentions", names mine)]
  for n in wanted do
    let some (_, c) := consts[n]? | continue
    emit "definition" [("name", .str n.toString), ("key", .str (nameKey n)), ("text", .str (constText consts c))]
  IO.println (Json.mkObj [("r", "end"), ("records", toJson (← count.get))]).compress
  return 0
