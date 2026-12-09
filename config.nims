# Compiler settings for every build in this project (the program, tests,
# sanitizer and fuzz builds). Release builds (-d:release) keep all of them.

switch("mm", "orc")             # automatic memory management: ref counting plus a cycle collector
switch("checks", "on")          # bounds, range, overflow, nil, field and object checks
switch("boundChecks", "on")
switch("rangeChecks", "on")
switch("overflowChecks", "on")
switch("assertions", "on")

# Every variable must be initialised before use, funcs can't change
# anything through their parameters, and effect tracking is strict.
switch("experimental", "strictDefs")
switch("experimental", "strictFuncs")
switch("experimental", "strictEffects")
switch("styleCheck", "error")

# Nim has no "all warnings" switch, so turn the relevant ones into errors.
for warning in ["Uninit", "ProveInit", "ProveField", "ObservableStores", "ResultUsed",
                "CaseTransition", "HoleEnumConv", "AnyEnumConv", "EnumConv", "UnsafeDefault",
                "UnsafeSetLen", "BareExcept", "ImplicitDefaultValue", "Deprecated",
                "GcUnsafe", "GcUnsafe2", "Effect", "CStringConv", "PtrToCstringConv",
                "CastSizes", "UnreachableCode", "UnusedImport"]:
  switch("warningAsError", warning & ":on")
for hint in ["XDeclaredButNotUsed", "DuplicateModuleImport"]:
  switch("hintAsError", hint & ":on")
