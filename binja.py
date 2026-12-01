muls=lambda f:sum(1 for t,_ in f.instructions if t and t[0].text.lower() in ("mul","imul","muls"))
most=max(bv.functions,key=muls)
i,a=next((t,a) for t,a in most.instructions if t and t[0].text.lower() in ("mul","imul","muls"))

s=next(s for s in bv.get_symbols() if "chkstk" in s.name.lower())
fs={bv.get_functions_containing(x.address)[0] for x in bv.get_code_refs(s.address)}
for c in (bv.get_functions_containing(x.address)[0].start for f in fs for x in bv.get_code_refs(f.start)):
    print(hex(c), hex(a), " ".join(t.text for t in i if t.type==InstructionTextTokenType.RegisterToken))
