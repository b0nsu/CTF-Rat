"""P2 bounded analysis executors.

These adapters deliberately report observations and candidates, never a solved
exploit.  They share one small envelope/artifact implementation so a later
tool consumes IDs/artifacts rather than a previous tool's terminal output.
"""
from __future__ import annotations
import argparse, base64, hashlib, json, os, platform, re, shutil, sys, tempfile, time, uuid
from datetime import datetime, timezone
from pathlib import Path
from .artifact import put_bytes, put_file, digest_bytes, get, metadata
from .runner import run, EXIT_DEPENDENCY, EXIT_INPUT, EXIT_POLICY, EXIT_TIMEOUT

VERSION="p2-mvp/1"; POLICY="sha256:"+hashlib.sha256(b"p2-local-executable-only").hexdigest()
PROFILE_ANALYSIS_SCHEMA="rat-profile/v2"
def _module_digest():
 # Content-addressed identity of the analysis/verdict logic itself (this file),
 # so tool provenance and verification-report trust bind to code, not to the
 # challenge binary being analyzed.
 h=hashlib.sha256()
 with open(os.path.realpath(__file__),"rb") as f:
  for b in iter(lambda:f.read(65536),b""): h.update(b)
 return "sha256:"+h.hexdigest()
ANALYSIS_BUILD_DIGEST=_module_digest()
VERIFY_BUILD_DIGEST=ANALYSIS_BUILD_DIGEST
P2_LIMITATIONS={
 "rat-profile":["format signals are not vulnerability proof"],
 "rat-slice":["call-path reachability only; no value-flow proof"],
 "rat-dyn":["local execution trace; remote equivalence is unproven"],
 "rat-fuzz":["builtin corpus has no coverage guidance"],
 "rat-heap":["timeline requires complete allocator events"],
 "rat-rop":["gadget candidates are not exploit success"],
 "rat-runtime":["runtime backend coverage is incomplete"],
 "rat-vm":["toy VM semantics only unless executable oracle passes"],
 "rat-verify":["local verification does not establish remote equivalence"],
}
def iso(): return datetime.now(timezone.utc).isoformat()
def root(a, binary=None):
    # M2 rework: the canonical index + artifact store resolve through the one
    # shared resolver so rat-profile lands in the same sqlite as revq/decomp.
    # --store stays honored as an explicit override (back-compat); the default
    # (no --store) converges to dirname(binary)/.rat like the other two tools.
    from .cache import resolve_index_root
    return resolve_index_root(binary or getattr(a, "binary", None), override=getattr(a, "store", None))
def fdigest(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(65536),b""): h.update(b)
 return "sha256:"+h.hexdigest()
def _executable_identity(name):
 path=shutil.which(name)
 if not path: return "missing"
 try: return fdigest(os.path.realpath(path))
 except OSError: return "unreadable"
def _profile_dependency_identity():
 """Deterministic identities of code/executables that shape profile artifacts."""
 return {"ratlib.analysis":ANALYSIS_BUILD_DIGEST,
         "file":_executable_identity("file"),
         "readelf":_executable_identity("readelf"),
         "strings":_executable_identity("strings")}
def canonical_digest(value):
 raw=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
 return "sha256:"+hashlib.sha256(raw).hexdigest()
def profile_environment(a):
 return {"binary":fdigest(a.binary),
         "libc":fdigest(a.libc) if getattr(a,"libc",None) and os.path.isfile(a.libc) else None,
         "loader":fdigest(a.loader) if getattr(a,"loader",None) and os.path.isfile(a.loader) else None}
def execution_environment(profile, sc, stderr_mode="pipe"):
 identity={"profile_environment":profile.get("environment",{}),
           "argv":[str(x) for x in sc.get("argv",[])],
           "cwd":sc.get("cwd"),
           "env":{str(k):str(v) for k,v in sc.get("env",{}).items()}}
 # Keep legacy/default PIPE identity stable while preventing non-default
 # diagnostic traces from verifying as if they had the default stdio topology.
 if stderr_mode!="pipe": identity["stdio"]={"stdout":"pipe","stderr":stderr_mode}
 return canonical_digest(identity)
def artifact(data, kind, name, r, media="application/json"):
    rec=put_bytes(data if isinstance(data,bytes) else json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode(),kind=kind,media_type=media,logical_name=name,root=r)
    return {k:rec[k] for k in ("kind","digest","media_type","size","logical_name")}
def load_json_artifact(digest, r, kind):
    """Read an artifact by digest, never by a producer-owned local path."""
    if not digest:
        raise ValueError("%s artifact digest is required" % kind)
    try:
        return json.loads(get(digest,root=r))
    except Exception as exc:
        raise ValueError("invalid %s artifact: %s" % (kind, exc)) from exc
def require_profile(a, r):
    profile=load_json_artifact(a.profile,r,"profile")
    if profile.get("binary_digest") != fdigest(a.binary):
        raise ValueError("profile binary digest does not match current binary")
    return profile
def envelope(name, binary, a, summary, artifacts=(), status="ok", diagnostics=(), code=0, started=None):
    started=started or iso(); finished=iso(); input_digest=fdigest(binary) if binary and os.path.isfile(binary) else "sha256:"+"0"*64
    doc={"schema":"rat.tool-result/v1","tool":{"name":name,"version":VERSION,"build_digest":ANALYSIS_BUILD_DIGEST},"run_id":"local","invocation_id":"invoke_"+uuid.uuid4().hex,"status":status,"started_at":started,"finished_at":finished,"duration_ms":max(0,int((datetime.fromisoformat(finished)-datetime.fromisoformat(started)).total_seconds()*1000)),"inputs":([{"role":"binary","digest":input_digest,"size":os.path.getsize(binary)}] if binary and os.path.isfile(binary) else []),"parameters":{k:v for k,v in vars(a).items() if k not in {"binary","store","format","command"} and v is not None},"summary":summary,"artifacts":list(artifacts),"findings":[],"diagnostics":[{"code":"p2","severity":"warning" if status!="ok" else "info","message":x} for x in diagnostics],"exit":{"code":code,"signal":None,"timed_out":status=="timeout","cancelled":False},"provenance":{"platform":{"os":sys.platform,"arch":platform.machine()},"dependency_versions":{},"policy_digest":POLICY,"cache":{"key":None,"hit":False,"source_invocation":None}}}
    if name in P2_LIMITATIONS:
        # Analysis output is deliberately non-promotable.  Only STATE's
        # evidence/primitive lifecycle may promote independently verified
        # observations.
        doc["extensions"]={"analysis_policy":{"maturity":"experimental","promotion_allowed":False,"evidence_quality":"heuristic","limitations":P2_LIMITATIONS[name]}}
    if doc["inputs"]:
        doc.setdefault("extensions", {})["subject_binding"] = {
            "role": "binary", "digest": input_digest,
        }
    return doc
def emit(doc,a):
    print(json.dumps(doc,sort_keys=True) if a.format=="json" else "%s: %s"%(doc["tool"]["name"],json.dumps(doc["summary"],ensure_ascii=False)))
    return doc["exit"]["code"]
def command(argv, timeout, stdin=None, cwd=None, env=None, stderr_mode="pipe"):
    return run(argv,timeout_seconds=timeout,input_bytes=stdin,cwd=cwd,env=env,tool_version=VERSION,stderr_mode=stderr_mode)
def scenario(path):
    if not path: return {}
    with open(path,encoding="utf-8") as f: s=json.load(f)
    if s.get("schema") not in (None,"rat.scenario/v1"): raise ValueError("unsupported scenario schema")
    return s
def scenario_stdin(sc):
    if "stdin" in sc and "stdin_base64" in sc: raise ValueError("scenario stdin encodings are mutually exclusive")
    if "stdin_base64" in sc:
        try: return base64.b64decode(sc["stdin_base64"],validate=True)
        except (ValueError,TypeError) as exc: raise ValueError("invalid scenario stdin_base64") from exc
    value=sc.get("stdin","")
    if not isinstance(value,str): raise ValueError("scenario stdin must be text")
    return value.encode()
def execute_binary(binary, sc, timeout, stderr_mode="pipe"):
    stdin=scenario_stdin(sc)
    argv=[binary]+[str(x) for x in sc.get("argv",[])]
    env={str(k):str(v) for k,v in sc.get("env",{}).items()}
    return command(argv,timeout,stdin=stdin,cwd=sc.get("cwd"),env=env,stderr_mode=stderr_mode)
def _profile_cache_keys(bdig, environment, dependencies=None):
    from .cache import canonical_key
    deps=dependencies or _profile_dependency_identity()
    return {k: canonical_key(binary_sha256=bdig,tool_name="rat-profile",tool_version=VERSION,
                              params={"artifact":k,"libc":environment.get("libc"),"loader":environment.get("loader")},
                              dep_versions=deps,output_schema="rat.tool-result/v1",
                              analysis_schema_version=PROFILE_ANALYSIS_SCHEMA)
            for k in ("profile","string-index")}
def _profile_cache_lookup(r, bdig, environment, dependencies=None):
    """Read-through the shared canonical index; miss on any inconsistency."""
    try:
        from .cache import Cache
        idx=Cache(r); keys=_profile_cache_keys(bdig,environment,dependencies)
        pe,se=idx.get_entry(keys["profile"]),idx.get_entry(keys["string-index"])
        if not (pe and se): return idx,keys,None,None,None
        profile_doc=json.loads(get(pe["path"],root=r))
        if profile_doc.get("binary_digest")!=bdig: return idx,keys,None,None,None
        profile_art={k:metadata(pe["path"],root=r)[k] for k in ("kind","digest","media_type","size","logical_name")}
        strings_art={k:metadata(se["path"],root=r)[k] for k in ("kind","digest","media_type","size","logical_name")}
        return idx,keys,profile_doc,(profile_art,strings_art),pe.get("source_invocation")
    except Exception:
        return None,None,None,None,None
def normalize_import(name):
    """Canonical import name: drop ELF version suffixes (`gets@GLIBC_2.2.5`,
    `gets@@GLIBC_2.2.5`) so a single spelling feeds both the dangerous-import
    signal and downstream sink matching (rat `_pwn_summary`)."""
    if not name: return name
    return name.split("@",1)[0]
def _elf_header_type(readelf_h):
    """Return 'exec' | 'dyn' | None from `readelf -h` ELF header `Type:` line.
    We read the real header field rather than substring-matching the whole
    dump, where 'DYN' also appears inside 'DYNAMIC' for non-PIE binaries."""
    for line in readelf_h.splitlines():
        s=line.strip()
        if s.startswith("Type:"):
            val=s.split(":",1)[1].strip().upper()
            if val.startswith("EXEC"): return "exec"
            if val.startswith("DYN"): return "dyn"
            if val.startswith("REL"): return "rel"
            if val.startswith("CORE"): return "core"
            return None
    return None
def _elf_protections(readelf_h, readelf_l):
    """PIE/NX/RELRO facts from the ELF header type and program headers.
    PIE is true only for an executable ET_DYN (interp present); a non-PIE
    ET_EXEC with a DYNAMIC segment is not PIE.  Returns the facts list."""
    etype=_elf_header_type(readelf_h)
    facts=[]
    has_interp=any("INTERP" in ln for ln in readelf_l.splitlines())
    # PIE: ET_EXEC -> False.  ET_DYN is PIE only when it is an *executable* DYN,
    # evidenced by an INTERP program header; a shared object (.so) is ET_DYN with
    # no INTERP and must not be asserted as PIE (R0-1).  An ET_DYN without INTERP
    # is ambiguous (shared object vs static-PIE executable), so omit PIE rather
    # than claim a direct fact.  Unknown header -> omit.
    if etype=="exec":
        facts.append({"kind":"elf.pie","value":False,"quality":"direct"})
    elif etype=="dyn" and has_interp:
        facts.append({"kind":"elf.pie","value":True,"quality":"direct"})
    # NX: a GNU_STACK program header whose flags lack 'E' (executable).
    stack_lines=[ln for ln in readelf_l.splitlines() if "GNU_STACK" in ln]
    if stack_lines:
        flags=_phdr_flags(stack_lines[0])
        facts.append({"kind":"elf.nx","value":"E" not in flags,"quality":"direct"})
    else:
        # No GNU_STACK header: toolchain default is a non-exec stack on modern
        # ld, but we cannot prove it from headers -> report unknown by omission.
        pass
    # RELRO: GNU_RELRO program header present (full vs partial not distinguished
    # here; BIND_NOW would require .dynamic FLAGS parsing).
    facts.append({"kind":"elf.relro","value":any("GNU_RELRO" in ln for ln in readelf_l.splitlines()),"quality":"direct"})
    return facts
def _elf_canary_fact(imports):
    """Stack-canary protection fact, or None when we cannot say.

    This is an *import-derived* signal only: the presence of the
    `__stack_chk_fail` dynamic symbol means the toolchain emitted stack
    protection for at least one function.  It does NOT prove the vulnerable
    function in question is instrumented, so the fact is quality 'derived',
    never 'direct'.  Absence of the import does not prove 'no canary' — a
    statically linked or stripped-dynsym binary can have canaries with no
    undefined symbol — so we return None (omit) rather than assert False
    (F5).  Dynamic-symbol absence is reported separately as omitted coverage.
    """
    for name in imports or []:
        if normalize_import(name) == "__stack_chk_fail":
            return {"kind": "elf.canary", "value": True, "quality": "derived"}
    return None
def _phdr_flags(line):
    """Extract the flag column (e.g. 'RW', 'RWE', 'R E') from a `readelf -lW`
    program-header line.  Flags are single letters among R/W/E after the sizes."""
    m=re.search(r"0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+([RWE ]{1,3})\s+0x",line)
    if m: return m.group(1).replace(" ","")
    # Fallback: last run of R/W/E letters before the alignment column.
    m=re.search(r"\b([RWE]{1,3})\b\s+0x[0-9a-fA-F]+\s*$",line.strip())
    return m.group(1) if m else ""
def _elf_undefined_imports(readelf_s):
    """Collect only UND dynamic symbols (external imports) from `readelf -sW`,
    normalized to drop version suffixes and deduplicated, order-stable."""
    out=[]; seen=set()
    for line in readelf_s.splitlines():
        # Symbol-table rows: "<num>: <value> <size> <type> <bind> <vis> UND <name>"
        m=re.match(r"\s*\d+:\s+[0-9a-fA-F]+\s+\d+\s+\S+\s+\S+\s+\S+\s+UND\s+(\S+)",line)
        if not m: continue
        name=normalize_import(m.group(1))
        if not name or name in seen: continue
        seen.add(name); out.append(name)
    return out
def profile(a):
    if not os.path.isfile(a.binary): return emit(envelope("rat-profile",a.binary,a,{},status="error",code=EXIT_INPUT,diagnostics=["binary missing"]),a)
    r=root(a,a.binary); started=iso(); bdig=fdigest(a.binary); environment=profile_environment(a); dependencies=_profile_dependency_identity()
    if getattr(a,"no_cache",False):
        keys=_profile_cache_keys(bdig,environment,dependencies)
        try:
            from .cache import Cache
            idx=Cache(r)
        except Exception:
            idx=None
        cached_doc,cached_arts,src_inv=None,None,None
    else:
        idx,keys,cached_doc,cached_arts,src_inv=_profile_cache_lookup(r,bdig,environment,dependencies)
    if cached_doc and cached_arts:
        cache_state="hit"; facts,signals,routes=cached_doc["facts"],cached_doc["signals"],cached_doc["routes"]
        arts=list(cached_arts)
    else:
        cache_state="miss"; facts=[]; signals=[]; routes=[]
        fileout=command(["file","--",a.binary],a.timeout).stdout.preview.decode(errors="replace").strip()
        # `file` prepends "<path>: " to the description; the path is the operator's,
        # not evidence, so detect ELF from the description after the first ": ".
        file_desc=fileout.split(": ",1)[1] if ": " in fileout else fileout
        readelf_h=command(["readelf","-hW",a.binary],a.timeout).stdout.preview.decode(errors="replace")
        readelf_l=command(["readelf","-lW",a.binary],a.timeout).stdout.preview.decode(errors="replace")
        readelf_s_res=command(["readelf","-sW",a.binary],a.timeout)
        readelf_s=readelf_s_res.stdout.preview.decode(errors="replace")
        # Whether the dynamic-symbol scan actually ran. If readelf is missing or
        # errored, an empty import list means "not scanned", not "no imports"
        # (review finding); record it so coverage/omitted stay honest on hit+miss.
        dynsym_scanned=readelf_s_res.exit_code==0 and bool(readelf_s.strip())
        is_elf=file_desc.startswith("ELF ") or _elf_header_type(readelf_h) in ("exec","dyn","rel","core")
        facts.append({"kind":"format","value":fileout,"quality":"direct"})
        if is_elf:
            facts.extend(_elf_protections(readelf_h,readelf_l))
            facts.append({"kind":"elf.dynsym-scanned","value":bool(dynsym_scanned),"quality":"direct"})
        imports=_elf_undefined_imports(readelf_s) if is_elf else []
        if is_elf:
            canary_fact=_elf_canary_fact(imports)
            if canary_fact is not None: facts.append(canary_fact)
        strings=command(["strings","-n","4","--",a.binary],a.timeout).stdout.preview.decode(errors="replace")
        import_set=set(imports)
        for api in ("gets","strcpy","strcat","sprintf","memcpy","read","scanf"):
            if api in import_set: signals.append({"detector":"dangerous-import/v1","target":api,"score":0.6,"false_positive_note":"import alone is not a vulnerability"})
        if signals: routes.append({"tool":"rat-slice","target":signals[0]["target"],"reason":"inspect direct call/data-flow before claim"})
        try:
            arts=[artifact({"binary_digest":bdig,"environment":environment,"facts":facts,"signals":signals,"routes":routes,"imports":imports},"profile","profile.json",r),artifact({"strings":strings.splitlines()[:1000]},"string-index","string-index.json",r)]
        except OSError as exc:
            # The default .rat object store may land in a read-only directory (e.g.
            # running against a binary under /usr/bin). Fail closed with a bounded
            # diagnostic instead of a raw traceback (R3-7).
            return emit(envelope("rat-profile",a.binary,a,{"store":r},status="error",
                                 code=EXIT_DEPENDENCY,
                                 diagnostics=["cannot write artifact store at %s: %s" % (r, type(exc).__name__)],
                                 started=started),a)
    # ELF is proven by a recorded protection fact (elf.pie/nx/relro), which is
    # only emitted for an ELF; this survives both miss and hit paths without
    # re-parsing the path-prefixed `file` string.
    is_elf=any(f["kind"].startswith("elf.") for f in facts)
    dynsym_scanned=any(f["kind"]=="elf.dynsym-scanned" and f["value"] for f in facts)
    if not is_elf:
        coverage="format-only; ELF protection facts skipped"
    elif dynsym_scanned:
        coverage="elf-header+program-header+dynamic-symbols"
    else:
        # readelf's dynamic-symbol scan did not run/produce output; do not claim
        # dynamic-symbol coverage we did not achieve (review finding).
        coverage="elf-header+program-header; dynamic-symbol scan unavailable"
    # Be honest about what the protection scan could not determine.  A canary
    # fact is only emitted when __stack_chk_fail is an undefined dynamic symbol;
    # its absence is "unknown", not "no canary" (F5).  NX is likewise omitted
    # when there is no GNU_STACK header.  Name these so the card / model do not
    # read a missing key as a proven absence.
    omitted=[]
    if is_elf:
        if not any(f["kind"]=="elf.canary" for f in facts):
            if dynsym_scanned:
                omitted.append("elf.canary (no __stack_chk_fail dynamic import; canary unknown, not absent)")
            else:
                omitted.append("elf.canary (dynamic-symbol scan unavailable; canary unknown)")
        if not any(f["kind"]=="elf.nx" for f in facts):
            omitted.append("elf.nx (no GNU_STACK program header)")
    doc=envelope("rat-profile",a.binary,a,{"format":next((f["value"] for f in facts if f["kind"]=="format"),""),"fact_count":len(facts),"signal_count":len(signals),"route_count":len(routes),"coverage":coverage,"coverage_omitted":omitted,"skipped_analyzers":[] if is_elf else ["elf-protections"]},arts,started=started)
    doc["tool_name"]="rat-profile"; doc["params_digest"]=keys["profile"] if keys else "unindexed"; doc["cache_state"]=cache_state
    doc["provenance"]["dependency_versions"]=dependencies
    # Register on miss AFTER the envelope exists so this run's invocation_id is
    # recorded as the source of any later hit.
    if cache_state=="miss" and idx and keys:
        try:
            idx.put_entry(keys["profile"],backend="profile_artifact",path=arts[0]["digest"],source_invocation=doc["invocation_id"])
            idx.put_entry(keys["string-index"],backend="profile_artifact",path=arts[1]["digest"],source_invocation=doc["invocation_id"])
        except Exception: pass
    doc["provenance"]["cache"]={"key":keys["profile"] if keys else None,"hit":cache_state=="hit","source_invocation":src_inv if cache_state=="hit" else None}
    return emit(doc,a)
DATA_SLICE_INPUT_APIS={"read","fgets","gets","scanf","__isoc99_scanf","recv","getchar","fgetc"}
def _data_slice_locate_function(cfg,project,target):
    for func in cfg.kb.functions.values():
        for ba in func.block_addrs_set:
            try: size=project.factory.block(ba).size
            except Exception: continue
            if ba<=target<ba+size: return func
    return None
def _data_slice_scan_registers(project,func,target,max_blocks=16):
    """Bounded, best-effort register/stack-local/memory-load scan over this
    function's blocks at or before the target address (VEX pretty-print
    regex, not a real def-use graph -- a summary, not a proof)."""
    stack_reg_names={"rsp","rbp","esp","ebp","sp","bp"}
    def reg_name(offset):
        try: return project.arch.register_names.get(int(offset))
        except Exception: return None
    registers=set(); stack_local=False; loads=0; stack_loads=0
    blocks=sorted(b for b in func.block_addrs_set if b<=target)[-max_blocks:]
    for ba in blocks:
        try: irsb=project.factory.block(ba).vex
        except Exception: continue
        for stmt in irsb.statements:
            text=str(stmt)
            for off in re.findall(r"GET:\w+\(offset=(\d+)\)",text):
                name=reg_name(off)
                if name: registers.add(name)
            offsets_here=re.findall(r"(?:GET:\w+|PUT)\(offset=(\d+)\)",text)
            if any(reg_name(o) in stack_reg_names for o in offsets_here): stack_local=True
            if re.search(r"\bLD[bl]e:",text):
                loads+=1
                if any(reg_name(o) in stack_reg_names for o in offsets_here): stack_loads+=1
    return sorted(registers),stack_local,loads,(loads-stack_loads)
def _parse_addr(value):
    try: return int(value,0)
    except (TypeError,ValueError): return None

ANGR_SOFT_LIMIT_BYTES=2*1024*1024
def angr_size_refusal(binary):
    """Diagnostic when a full-program CFGFast would be unsafe, else None.

    Measured on this host: 0.96MB ~85s/532MB RSS, 3.9MB >10min/1.3GB.  The
    refusal is a bounded-analysis contract, not a silent downgrade: callers
    report status=partial with this diagnostic.  RAT_ALLOW_LARGE=1 overrides.
    """
    if os.environ.get("RAT_ALLOW_LARGE") in {"1","true","yes"}: return None
    try: size=os.path.getsize(binary)
    except OSError: return None
    if size<=ANGR_SOFT_LIMIT_BYTES: return None
    return ("input %.1fMB exceeds the %.1fMB full-program CFGFast soft limit; "
            "refusing instead of hanging/OOM (set RAT_ALLOW_LARGE=1 to override)"
            %(size/1024/1024,ANGR_SOFT_LIMIT_BYTES/1024/1024))

def _data_slice(a,r,started,profile):
    target=_parse_addr(a.backward_addr)
    if target is None:
        return emit(envelope("rat-slice",a.binary,a,{"analysis_kind":"data"},status="error",code=EXIT_INPUT,diagnostics=["--backward requires an address"],started=started),a)
    too_large=angr_size_refusal(a.binary)
    if too_large:
        return emit(envelope("rat-slice",a.binary,a,{"analysis_kind":"data","coverage":"refused"},status="partial",diagnostics=[too_large],started=started),a)
    try:
        import angr
        project=angr.Project(a.binary,auto_load_libs=False); cfg=project.analyses.CFGFast(normalize=True)
        func=_data_slice_locate_function(cfg,project,target)
        if func is None:
            return emit(envelope("rat-slice",a.binary,a,{"analysis_kind":"data","coverage":"incomplete"},status="partial",diagnostics=["target address not found in any recovered function"],started=started),a)
        registers,stack_local,loads,unresolved_aliases=_data_slice_scan_registers(project,func,target)
        callgraph=cfg.kb.functions.callgraph
        def callee_names(addr):
            return sorted({cfg.kb.functions[n].name for n in callgraph.successors(addr) if n in cfg.kb.functions}) if addr in callgraph else []
        direct_calls=callee_names(func.addr)
        input_calls=sorted(set(direct_calls)&DATA_SLICE_INPUT_APIS)
        depth_budget=max(0,min(int(a.depth or 0),2))
        callers_by_depth={}
        frontier={func.addr}; seen={func.addr}
        for d in range(1,depth_budget+1):
            nxt=set()
            for addr in frontier:
                if addr in callgraph:
                    nxt |= {p for p in callgraph.predecessors(addr) if p in cfg.kb.functions and p not in seen}
            if not nxt: break
            callers_by_depth[d]=sorted(cfg.kb.functions[n].name for n in nxt)
            seen |= nxt; frontier=nxt
        unresolved_indirect=1 if getattr(func,"has_unresolved_calls",False) else 0
        payload={
            "analysis_kind":"data","source":a.source,
            "target":{"address":"%#x"%target,"function":func.name},
            "within_function":{"registers_read":registers,"stack_locals_referenced":stack_local,
                                 "direct_calls":direct_calls,"input_api_calls":input_calls},
            "interproc":{"depth":depth_budget,"callers_by_depth":callers_by_depth},
            "claim":"dependency-candidate",
            "unresolved_aliases":unresolved_aliases,"unresolved_indirect_calls":unresolved_indirect,
        }
        diagnostics=["backward data slice is a bounded VEX-text summary, not a proven def-use graph",
                     "heap/global aliasing and indirect calls are not resolved; see unresolved_* counts"]
        return emit(envelope("rat-slice",a.binary,a,payload,status="ok",diagnostics=diagnostics,started=started),a)
    except Exception as exc:
        return emit(envelope("rat-slice",a.binary,a,{"analysis_kind":"data","coverage":"incomplete"},status="partial",diagnostics=["angr analysis incomplete: %s"%type(exc).__name__],started=started),a)
def slice_(a):
    r=root(a,a.binary); started=iso()
    try: profile=require_profile(a,r)
    except ValueError as exc: return emit(envelope("rat-slice",a.binary,a,{},status="error",code=EXIT_INPUT,diagnostics=[str(exc)],started=started),a)
    # Input-contract validation is independent of angr availability: a malformed
    # request is a usage error whether or not the analysis engine is present.
    mode=getattr(a,"mode","call-path")
    if mode=="data" and _parse_addr(a.backward_addr) is None:
        return emit(envelope("rat-slice",a.binary,a,{"analysis_kind":"data"},status="error",code=EXIT_INPUT,diagnostics=["--backward requires an address"],started=started),a)
    if mode!="data" and not a.from_loc:
        return emit(envelope("rat-slice",a.binary,a,{"analysis_kind":"call-path"},status="error",code=EXIT_INPUT,diagnostics=["--from is required in call-path mode"],started=started),a)
    try:
        import angr
    except ImportError:
        return emit(envelope("rat-slice",a.binary,a,{"analysis_kind":mode,"coverage":"unavailable"},status="partial",diagnostics=["angr dependency missing; no synthetic slice emitted"],started=started),a)
    if mode=="data":
        return _data_slice(a,r,started,profile)
    too_large=angr_size_refusal(a.binary)
    if too_large:
        return emit(envelope("rat-slice",a.binary,a,{"analysis_kind":mode,"coverage":"refused"},status="partial",diagnostics=[too_large],started=started),a)
    try:
        project=angr.Project(a.binary,auto_load_libs=False); cfg=project.analyses.CFGFast(normalize=True)
        funcs=list(cfg.kb.functions.values())
        def locate(value):
            needle=value.lower().replace("@plt","")
            for f in funcs:
                if f.name.lower().replace("@plt","")==needle: return f
            try: address=int(value,0)
            except ValueError: return None
            return cfg.kb.functions.get(address)
        src, sink=locate(a.from_loc), locate(a.to_loc) if a.to_loc else None
        nodes=[]; edges=[]; paths=[]
        if src:
            nodes.append({"id":"%#x"%src.addr,"address":"%#x"%src.addr,"function":src.name})
        if src and sink:
            import networkx as nx
            try: paths=[nx.shortest_path(cfg.functions.callgraph,src.addr,sink.addr)][:1]
            except (nx.NetworkXNoPath, nx.NodeNotFound): paths=[]
            for path in paths:
                for addr in path:
                    f=cfg.kb.functions.get(addr)
                    ir_blocks=[]
                    if f:
                        for block_addr in list(f.block_addrs_set)[:max(1,a.depth)]:
                            try:
                                vex=project.factory.block(block_addr).vex
                                ir_blocks.append({"address":"%#x"%block_addr,"vex_statements":len(vex.statements),"jumpkind":vex.jumpkind})
                            except Exception: pass
                    node={"id":"%#x"%addr,"address":"%#x"%addr,"function":f.name if f else "unknown","ir_blocks":ir_blocks}
                    if node not in nodes: nodes.append(node)
                edges += [{"from":"%#x"%x,"to":"%#x"%y,"kind":"cfg.call","quality":"direct"} for x,y in zip(path,path[1:])]
        unresolved=sum(1 for f in funcs if getattr(f,"has_unresolved_calls",False))
        payload={"binary_digest":fdigest(a.binary),"profile_digest":a.profile,"nodes":nodes,"edges":edges,"unresolved_indirect_edges":unresolved,"frontier":[]}
        arts=[artifact(payload,"static-slice","slice.json",r)]
        status="ok" if paths else "partial"
        return emit(envelope("rat-slice",a.binary,a,{"analysis_kind":"call-path","nodes":len(nodes),"edges":len(edges),"sources_reached":bool(src),"sinks_reached":bool(sink and paths),"coverage":"angr CFGFast callgraph + VEX IR blocks","unresolved_indirect_edges":unresolved,"path_count":len(paths)},arts,status=status,diagnostics=(["no CFG call path; no data-flow claim made"] if not paths else ["call-path reachability is not a data-flow proof"]),started=started),a)
    except Exception as exc:
        return emit(envelope("rat-slice",a.binary,a,{"analysis_kind":"call-path","coverage":"incomplete"},status="partial",diagnostics=["angr analysis incomplete: %s"%type(exc).__name__],started=started),a)
def dyn(a):
    r=root(a,a.binary); started=iso()
    try: profile=require_profile(a,r)
    except ValueError as exc: return emit(envelope("rat-dyn",a.binary,a,{},status="error",code=EXIT_INPUT,diagnostics=[str(exc)],started=started),a)
    mode=getattr(a,"stderr_mode","pipe")
    if a.break_loc and mode!="pipe":
        return emit(envelope("rat-dyn",a.binary,a,{},status="error",code=EXIT_INPUT,
                             diagnostics=["nondefault stderr topology cannot be matched by the separate GDB breakpoint run"],started=started),a)
    sc=scenario(a.scenario); p=execute_binary(a.binary,sc,a.timeout,stderr_mode=mode)
    out=p.stdout.preview; err=p.stderr.preview; events=[{"event":"process.exit","exit_code":p.exit_code,"signal":p.signal,"timed_out":p.timed_out}]
    registers={}
    # GDB is optional.  A requested breakpoint is either observed structurally
    # or reported as dependency-missing/partial; we never invent registers.
    if a.break_loc:
        if shutil.which("gdb"):
            # The debugger observation must exercise the same invocation as
            # the ordinary trace; otherwise a breakpoint hit is not evidence
            # about the scenario that produced the trace artifact.
            gp=command(["gdb","-q","-nx","-batch","-ex","break "+a.break_loc,"-ex","run","-ex","info registers","--args",a.binary,*[str(x) for x in sc.get("argv",[])]],a.timeout,stdin=scenario_stdin(sc),cwd=sc.get("cwd"),env={str(k):str(v) for k,v in sc.get("env",{}).items()})
            gtext=(gp.stdout.preview+gp.stderr.preview).decode(errors="replace")
            for key,val in re.findall(r"\b([a-z]{2,3})\s+0x([0-9a-f]+)",gtext): registers[key]="0x"+val
            events.append({"event":"breakpoint","location":a.break_loc,"hit":bool(registers),"registers":registers})
        else:
            events.append({"event":"breakpoint","location":a.break_loc,"hit":False,"reason":"gdb dependency missing"})
    for marker in sc.get("markers",[]):
        events.append({"event":"marker","marker":marker,"observed":marker.encode() in out+err})
    status="timeout" if p.timed_out else ("ok" if p.exit_code==0 else "partial")
    arts=[artifact({"binary_digest":fdigest(a.binary),"profile_digest":a.profile,"environment_digest":execution_environment(profile,sc,stderr_mode=mode),"stdio":{"stdin":"pipe","stdout":"pipe","stderr":mode},"scope":"local-only","events":events},"execution-trace","trace.json",r),artifact(out,"io-transcript","stdout.bin",r,"application/octet-stream"),artifact(err,"io-transcript","stderr.bin",r,"application/octet-stream")]
    return emit(envelope("rat-dyn",a.binary,a,{"exit":p.exit_code,"signal":p.signal,"trace_span":len(events),"hit_counts":{"breakpoint":int(any(e["event"]=="breakpoint" and e.get("hit") for e in events))},"register_observations":len(registers),"memory_observations":0,"last_event":events[-1]["event"],"dropped_events":0,"scenario_step":sc.get("name","run")},arts,status=status,diagnostics=(["wall timeout; last stable event retained"] if p.timed_out else []),code=p.exit_code if not p.timed_out else EXIT_TIMEOUT,started=started),a)
def _verify_conditions(expected, process, scenario_doc):
    if "exit_code" in expected and process.exit_code != expected["exit_code"]: return False
    if "stdout_regex" in expected and not re.search(expected["stdout_regex"], process.stdout.preview.decode(errors="replace")): return False
    if "stderr_regex" in expected and not re.search(expected["stderr_regex"], process.stderr.preview.decode(errors="replace")): return False
    if "file_digests" in expected:
        files=expected["file_digests"]
        base=Path(scenario_doc.get("cwd") or os.getcwd()).resolve()
        if not isinstance(files,dict) or not files: return False
        for name,digest in files.items():
            if not isinstance(name,str) or not isinstance(digest,str): return False
            candidate=(base / name).resolve()
            if (candidate != base and base not in candidate.parents) or not candidate.is_file() or fdigest(candidate)!=digest: return False
    return not process.timed_out

def _strict_expect(scenario_doc):
    """Validate the executable oracle shared by verify and VM lifting."""
    expected=scenario_doc.get("expect",{})
    allowed={"exit_code","stdout_regex","stderr_regex","file_digests"}
    if not isinstance(expected,dict) or not expected:
        raise ValueError("executable oracle requires a non-empty expect condition")
    if set(expected)-allowed:
        raise ValueError("unsupported verification condition")
    return expected

def _oracle_argv(spec):
    """Accept an executable or a JSON argv array; never invoke a shell."""
    if not spec: return None
    if spec.lstrip().startswith("["):
        argv=json.loads(spec)
        if not isinstance(argv,list) or not argv or not all(isinstance(x,str) and x for x in argv):
            raise ValueError("oracle JSON must be a non-empty argv array")
        return argv
    return [spec]

def verify(a):
    r=root(a,a.binary); started=iso()
    try:
        profile=require_profile(a,r); trace=load_json_artifact(a.trace,r,"execution trace")
        if trace.get("binary_digest") != fdigest(a.binary): raise ValueError("trace binary digest does not match current binary")
    except ValueError as exc: return emit(envelope("rat-verify",a.binary,a,{},status="error",code=EXIT_INPUT,diagnostics=[str(exc)],started=started),a)
    sc=scenario(a.scenario); reps=max(1,a.runs); results=[]; expected=sc.get("expect",{})
    try:
        oracle_argv=_oracle_argv(a.oracle)
        if not expected and not oracle_argv: raise ValueError("verification requires scenario expect or --oracle")
        if expected: _strict_expect(sc)
        if not all(isinstance(getattr(a,key),str) and getattr(a,key) for key in ("claim","primitive","exploit_task")): raise ValueError("verification PASS provenance requires --claim, --primitive, and --exploit-task")
    except (ValueError,json.JSONDecodeError) as exc:
        return emit(envelope("rat-verify",a.binary,a,{},status="error",code=EXIT_POLICY,diagnostics=[str(exc)],started=started),a)
    environment_match=trace.get("environment_digest")==execution_environment(profile,sc)
    for _ in range(reps):
        p=execute_binary(a.binary,sc,a.timeout); ok=_verify_conditions(expected,p,sc) if expected else True; oracle_result=None
        if oracle_argv:
            payload={"schema":"rat.verification-oracle-input/v1","binary_digest":fdigest(a.binary),"environment_digest":execution_environment(profile,sc),"exit_code":p.exit_code,"timed_out":p.timed_out,"stdout":p.stdout.preview.decode(errors="replace"),"stderr":p.stderr.preview.decode(errors="replace")}
            oracle=command(oracle_argv,a.timeout,stdin=json.dumps(payload,sort_keys=True).encode())
            oracle_result={"argv":oracle.argv,"exit":oracle.exit_code,"timed_out":oracle.timed_out,"stdout":oracle.stdout.preview.decode(errors="replace"),"stderr":oracle.stderr.preview.decode(errors="replace")}
            oracle_result["artifact"]=artifact(oracle_result,"verification-oracle","oracle.json",r)["digest"]
            ok=ok and not oracle.timed_out and oracle.exit_code==0
        results.append({"exit":p.exit_code,"timed_out":p.timed_out,"conditions_met":ok,"oracle":oracle_result})
    verdict="pass" if environment_match and all(x["conditions_met"] for x in results) else ("inconclusive" if not environment_match or any(x["timed_out"] for x in results) else "fail")
    status="ok" if verdict=="pass" else ("timeout" if verdict=="inconclusive" else "partial")
    report={"schema":"rat.verification-report/v1","verdict":verdict,"repetitions":reps,"environment_match":environment_match,"scope":"local-only","provenance":{"claim_id":a.claim,"primitive_id":a.primitive,"exploit_task_id":a.exploit_task,"trace_digest":a.trace,"environment_digest":execution_environment(profile,sc)},"results":results,"producer":{"tool":"rat-verify","build_digest":VERIFY_BUILD_DIGEST}}
    arts=[artifact(report,"verification-report","verification.json",r)]
    diagnostics=[]
    if not environment_match: diagnostics.append("trace environment does not match this verification scenario")
    if verdict!="pass": diagnostics.append("only pass may support confirmed finding or primitive PASS")
    return emit(envelope("rat-verify",a.binary,a,{"verdict":verdict,"repetitions":reps,"environment_match":environment_match,"scope":"local-only","failed_conditions":[i for i,x in enumerate(results) if not x["conditions_met"]]},arts,status=status,diagnostics=diagnostics,code=0 if verdict=="pass" else (EXIT_TIMEOUT if verdict=="inconclusive" else 1),started=started),a)
def fuzz(a):
    r=root(a,a.binary); started=iso(); corpus=[]
    if a.corpus and os.path.isdir(a.corpus): corpus=[Path(a.corpus,x).read_bytes() for x in os.listdir(a.corpus) if os.path.isfile(Path(a.corpus,x))]
    corpus=corpus or [b"",b"A",b"A"*16,b"A"*128]; deadline=time.monotonic()+a.budget; crashes={}; non_crash_exits={}; runs=0
    while time.monotonic()<deadline:
        data=corpus[runs%len(corpus)]; p=command([a.binary],min(a.timeout,max(.01,deadline-time.monotonic())),stdin=data); runs+=1
        if p.signal and not p.timed_out:
            sig="signal:%s"%p.signal
            # A unique failure remains a proposed signal unless the exact
            # testcase reproduces three times under the same local scenario.
            reproduced=0
            for _ in range(3):
                remaining=deadline-time.monotonic()
                if remaining<=0: break
                q=command([a.binary],min(a.timeout,max(.01,remaining)),stdin=data)
                reproduced += int(q.exit_code == p.exit_code and not q.timed_out)
            if reproduced == 3: crashes.setdefault(sig,data)
        elif p.exit_code and not p.timed_out:
            non_crash_exits.setdefault("exit:%s"%p.exit_code,0); non_crash_exits["exit:%s"%p.exit_code]+=1
    arts=[artifact({"execs":runs,"crashes":list(crashes),"non_crash_exits":non_crash_exits},"fuzz-corpus","fuzz.json",r)]+[artifact(v,"crash-input","crash-%s.bin"%i,r,"application/octet-stream") for i,v in enumerate(crashes.values())]
    return emit(envelope("rat-fuzz",a.binary,a,{"execs":runs,"coverage":"unavailable without optional engine","unique_crash":len(crashes),"unique_hang":0,"non_crash_exit":non_crash_exits,"corpus_delta":0},arts,status="partial",diagnostics=["budget exhaustion is a normal partial result; only reproduced signal exits are crash candidates"],started=started),a)
def heap(a):
    r=root(a,a.binary); started=iso(); trace=json.load(open(a.trace,encoding="utf-8")) if a.trace else scenario(a.scenario); events=trace.get("events",[]); violations=[]
    for e in events:
        if all(k in e for k in ("chunk","target","encoded_fd")) and e["encoded_fd"] != (e["target"] ^ (e["chunk"]>>12)): violations.append("safe-linking mismatch")
    arts=[artifact({"events":events,"violations":violations},"heap-timeline","heap.json",r)]
    return emit(envelope("rat-heap",a.binary,a,{"allocator":trace.get("allocator","unknown"),"event_count":len(events),"bin_count":len(trace.get("bins",{})),"invariant_violations":violations,"ambiguity":trace.get("gaps",[])},arts,status="partial" if trace.get("gaps") else "ok",diagnostics=(["trace gap makes crossing invariants unknown"] if trace.get("gaps") else []),started=started),a)
def rop(a):
    r=root(a,a.binary); started=iso(); p=command(["objdump","-d","--",a.binary],a.timeout); gadgets=[x.strip() for x in p.stdout.preview.decode(errors="replace").splitlines() if re.search(r"\b(ret|pop\s+%rdi)",x)]
    # A name is not proof.  Exploit-oriented ROP consumes only an active P1
    # primitive PASS from the local state stream.
    active = bool(a.index_only)
    if not a.index_only and a.primitive and a.input_digest and a.environment_digest:
        try:
            from .state_v2 import Stream
            prim = Stream(os.path.dirname(r)).view()["primitives"].get(a.primitive, {})
            active = (a.input_digest == fdigest(a.binary) and prim.get("status") == "pass"
                      and prim.get("input_digest") == a.input_digest
                      and prim.get("environment_digest") == a.environment_digest)
        except Exception:
            active = False
    blocked=not active; status="error" if blocked else "ok"; code=EXIT_POLICY if blocked else 0
    arts=[artifact({"gadgets":gadgets[:500],"goal":a.goal,"candidate_is_not_exploit_success":True},"gadget-index","gadgets.json",r)]
    diagnostic="index-only artifacts cannot be promoted" if a.index_only else ("active verified primitive, input digest, and environment digest required for exploit-oriented mode" if blocked else "candidates require verify")
    return emit(envelope("rat-rop",a.binary,a,{"gadget_count":len(gadgets),"goal":a.goal,"index_only":a.index_only,"candidate_count":0 if blocked else len(gadgets),"constraints":{"alignment":"not proven","bad_bytes":"not assessed"}},arts,status=status,diagnostics=[diagnostic],code=code,started=started),a)
def runtime(a):
    r=root(a,a.binary); started=iso(); sc=scenario(a.scenario)
    backend=a.backend
    if backend=="qiling":
        if not a.rootfs or not os.path.isdir(a.rootfs):
            return emit(envelope("rat-runtime",a.binary,a,{"backend":backend,"unsupported":"rootfs missing"},status="partial",diagnostics=["Qiling requires an explicit rootfs; no host fallback"],started=started),a)
        adapter=os.path.join(os.path.dirname(os.path.dirname(__file__)),"rat-qiling")
        q=command([adapter,a.binary,"--rootfs",a.rootfs,"--timeout",str(a.timeout)],a.timeout+1)
        return emit(envelope("rat-runtime",a.binary,a,{"backend":backend,"guest_arch":"unknown","environment_digest":fdigest(a.binary),"exit":q.exit_code,"syscall_coverage":"qiling adapter"},[artifact(q.stdout.preview,"runtime-manifest","qiling.json",r,"application/json")],status="ok" if q.exit_code==0 else "partial",diagnostics=(["qiling adapter returned partial"] if q.exit_code else []),code=q.exit_code,started=started),a)
    if backend=="qemu":
        qemu=shutil.which("qemu-x86_64")
        if not qemu:
            return emit(envelope("rat-runtime",a.binary,a,{"backend":backend,"unsupported":"qemu-x86_64 dependency missing"},status="partial",diagnostics=["install qemu-user"],started=started),a)
        stdin=scenario_stdin(sc); p=command([qemu,a.binary,*[str(x) for x in sc.get("argv",[])]],a.timeout,stdin=stdin,cwd=sc.get("cwd"),env={str(k):str(v) for k,v in sc.get("env",{}).items()})
    else:
        p=execute_binary(a.binary,sc,a.timeout)
    arts=[artifact({"backend":backend,"exit":p.exit_code,"binary_digest":fdigest(a.binary)},"runtime-manifest","runtime.json",r)]
    return emit(envelope("rat-runtime",a.binary,a,{"backend":backend,"guest_arch":platform.machine(),"environment_digest":fdigest(a.binary),"exit":p.exit_code,"syscall_coverage":"unavailable"},arts,status="timeout" if p.timed_out else "ok",code=EXIT_TIMEOUT if p.timed_out else p.exit_code,started=started),a)
def vm(a):
    r=root(a,a.binary); started=iso(); code=Path(a.bytecode).read_bytes() if a.bytecode else b""; spec={1:1,2:0,3:0,4:0,5:1,255:0}; unknown=[]; ops=[]; pc=0
    while pc < len(code):
        op=code[pc]; ops.append(op)
        if op not in spec: unknown.append(hex(op)); pc+=1
        else: pc += 1+spec[op]
    candidate=b""; pc=0
    # Small, explicitly labelled differential lift for the documented toy VM:
    # INP; PUSH key; XOR; CMP target. Unknown semantics never produce input.
    while pc+5 < len(code) and code[pc:pc+1]==b"\x02" and code[pc+1:pc+2]==b"\x01" and code[pc+3:pc+5]==b"\x03\x05":
        candidate += bytes([code[pc+2]^code[pc+5]]); pc += 6
    verified=False
    if a.solve and candidate and a.oracle:
        try:
            oracle=scenario(a.oracle); oracle["stdin"]=candidate.decode("latin1")
            p=execute_binary(a.binary,oracle,a.timeout); expected=oracle.get("expect",{})
            verified=_verify_conditions(_strict_expect(oracle),p,oracle)
        except (OSError,ValueError): verified=False
    ops=sorted(set(ops)); candidates=[{"input_hex":candidate.hex(),"verified":verified}] if candidate and verified else []
    arts=[artifact({"opcodes":ops,"unknown":unknown,"dispatch":a.dispatch,"derived_candidate_hex":candidate.hex() if candidate else None,"candidate_verified":verified},"opcode-table","opcodes.json",r)]
    status="partial" if unknown or (a.solve and candidate and not verified) else "ok"
    diagnostics=[]
    if a.solve and candidate and not verified: diagnostics.append("candidate withheld: executable oracle did not pass")
    return emit(envelope("rat-vm",a.binary,a,{"dispatcher_confidence":0.0 if not a.dispatch else 0.5,"opcode_count":len(ops),"lifted_count":1 if candidate else 0,"unknown_opcode":unknown,"solve_candidates":candidates},arts,status=status,diagnostics=diagnostics,started=started),a)
def parser():
    p=argparse.ArgumentParser(); p.add_argument("binary"); p.add_argument("--timeout",type=float,default=5); p.add_argument("--max-output",type=int,default=65536); p.add_argument("--format",choices=("text","json"),default="text"); p.add_argument("--store"); p.add_argument("--no-cache",action="store_true"); return p
_DIGEST_HANDOFF_EPILOG = (
    "P2 digest handoff: --profile/--trace take an artifact DIGEST, not a path.\n"
    "Get the profile digest first, then feed it in:\n"
    "  PROFILE=$(rat-profile \"$BIN\" --format json | jq -r .artifacts[0].digest)\n"
    "  rat-dyn \"$BIN\" --profile \"$PROFILE\" --scenario scen.json\n"
    "rat-verify additionally needs the rat-dyn trace digest:\n"
    "  TRACE=$(rat-dyn \"$BIN\" --profile \"$PROFILE\" --scenario scen.json --format json | jq -r '.artifacts[]|select(.kind==\"execution-trace\").digest')\n"
    "  rat-verify \"$BIN\" --profile \"$PROFILE\" --trace \"$TRACE\" --scenario scen.json --oracle scen.json"
)
def main(which, argv=None):
    p=parser()
    if which in ("rat-dyn","rat-verify"):
        p.epilog=_DIGEST_HANDOFF_EPILOG; p.formatter_class=argparse.RawDescriptionHelpFormatter
    if which=="rat-profile": p.add_argument("--libc"); p.add_argument("--loader"); fn=profile
    elif which=="rat-slice": p.add_argument("--profile",required=True); p.add_argument("--from",dest="from_loc"); p.add_argument("--to",dest="to_loc"); p.add_argument("--direction",default="forward"); p.add_argument("--depth",type=int,default=4); p.add_argument("--mode",choices=["call-path","data"],default="call-path"); p.add_argument("--backward",dest="backward_addr"); p.add_argument("--source",default=None); fn=slice_
    elif which=="rat-dyn": p.add_argument("--profile",required=True); p.add_argument("--scenario",required=True); p.add_argument("--break",dest="break_loc"); p.add_argument("--watch"); p.add_argument("--stderr-mode",choices=["pipe","devnull","stdout"],default="pipe"); fn=dyn
    elif which=="rat-verify": p.add_argument("--profile",required=True); p.add_argument("--trace",required=True); p.add_argument("--scenario",required=True); p.add_argument("--claim"); p.add_argument("--primitive"); p.add_argument("--exploit-task"); p.add_argument("--oracle"); p.add_argument("--runs",type=int,default=3); fn=verify
    elif which=="rat-fuzz": p.add_argument("--harness"); p.add_argument("--budget",type=float,default=.2); p.add_argument("--corpus"); p.add_argument("--engine",default="builtin"); fn=fuzz
    elif which=="rat-heap": p.add_argument("--scenario"); p.add_argument("--trace"); p.add_argument("--libc"); fn=heap
    elif which=="rat-rop": p.add_argument("--goal"); p.add_argument("--constraints"); p.add_argument("--primitive"); p.add_argument("--input-digest"); p.add_argument("--environment-digest"); p.add_argument("--index-only",action="store_true"); fn=rop
    elif which=="rat-runtime": p.add_argument("--backend",choices=("native","qemu","qiling"),default="native"); p.add_argument("--scenario",required=True); p.add_argument("--rootfs"); fn=runtime
    else: p.add_argument("--dispatch"); p.add_argument("--trace"); p.add_argument("--bytecode"); p.add_argument("--solve",action="store_true"); p.add_argument("--oracle"); fn=vm
    a=p.parse_args(argv); return fn(a)
