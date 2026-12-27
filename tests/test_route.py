import copy, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bin"))
from ratlib.route import route
from ratlib.schema import ValidationError, validate

def rev_checker():
    return {"functions":[{"name":"check","calls":["memcmp@GLIBC_2.2.5"],"strings":["Correct","Wrong"]}]}

class RouterV2(unittest.TestCase):
    def test_contract_has_no_ranking_or_representative_fields(self):
        doc=route(profile={"imports":["gets"],"facts":[{"kind":"elf.nx","value":True}]})
        validate(doc,"rat.route-result/v2")
        self.assertFalse({"track","subroute","confidence","alternatives","score_semantics","conflict"}&set(doc))
        self.assertEqual(doc["commitment"],"provisional"); self.assertIsNone(doc["skill"])

    def test_dimensions_coexist_without_erasing_evidence(self):
        doc=route(profile={"imports":["malloc","free","printf","read","gets"]},
                  revq=rev_checker(),interesting=[{"func":"check","score":9}])
        self.assertEqual(set(doc["dimensions"]["vulnerability_surfaces"]),
                         {"heap-lifetime-candidate","format-string-candidate","stack-overwrite-candidate"})
        self.assertIn("checker",doc["dimensions"]["program_shapes"])
        self.assertIsNone(doc["decision"])
        self.assertEqual(doc["commitment"],"provisional")
        validate(doc,"rat.route-result/v2")
        self.assertEqual({item["query"] for item in doc["next"]},{"rat query func","rat query pwn"})

    def test_observation_order_does_not_change_meaning(self):
        profile={"imports":["free","gets","malloc","printf","read"],"facts":[{"kind":"elf.nx","value":True}]}
        a=route(profile=profile,revq=rev_checker(),interesting=[{"func":"check","score":1}])
        profile["imports"].reverse(); b=route(profile=profile,revq=copy.deepcopy(rev_checker()),interesting=[{"func":"check","score":99}])
        self.assertEqual(a,b)

    def test_mixed_checker_evidence_stays_heuristic_but_concrete_probe_dominates(self):
        doc=route(profile={"imports":["read"]},
                  revq=rev_checker(),interesting=[{"func":"check","score":9}])
        self.assertEqual(doc["decision"]["action"],"rat query func")
        self.assertEqual(doc["decision"]["evidence_quality"],"heuristic")
        self.assertEqual(doc["decision"]["evidence_qualities"]["compare-calls"],"fact")
        self.assertEqual(doc["decision"]["specificity"],"concrete")

    def test_independent_fact_backed_leads_do_not_force_recommendation(self):
        doc=route(profile={"imports":["malloc","free","printf","read"]})
        validate(doc,"rat.route-result/v2")
        self.assertIsNone(doc["decision"])
        self.assertEqual(doc["commitment"],"provisional")
        self.assertEqual({a["target"] for a in doc["next"] if a["query"]=="rat query pwn"},
                         {"inspect-bounded-allocator-callsites-and-lifetimes",
                          "inspect-bounded-format-callsites-before-runtime-probe",
                          "inspect-bounded-input-callsite-then-measure-overwrite"})
        for action in doc["next"]:
            self.assertIn("resolves",action)
            self.assertIn("expected_evidence",action)
            self.assertIn("cost",action)
            self.assertIn("evidence_quality",action)

    def test_imports_never_commit_or_lock_skill(self):
        for imports in (["malloc","free"],["printf","read"],["gets"],["copy_from_user"]):
            doc=route(profile={"imports":imports})
            self.assertEqual(doc["commitment"],"provisional"); self.assertIsNone(doc["skill"])

    def test_no_evidence_is_unknown(self):
        doc=route(); self.assertEqual(doc["commitment"],"unknown"); self.assertIsNone(doc["decision"])

    def test_crypto_hint_reports_string_source_without_matching_desktop_path(self):
        rev={"strings":[{"addr":0x1000,"val":r"C:\Users\dev\Desktop\sample.pdb"},
                        {"addr":0x2000,"val":"AES-256 key required"}]}
        doc=route(revq=rev)
        hints=[s for s in doc["signals"] if s["kind"]=="crypto-hint"]
        self.assertEqual(len(hints),1)
        self.assertEqual(hints[0]["value"],[{"algorithm":"aes","matched_text":"AES",
                                                "source":"revq.strings","string":"AES-256 key required",
                                                "address":0x2000}])
        only_path=route(revq={"strings":rev["strings"][:1]})
        self.assertFalse(any(s["kind"]=="crypto-hint" for s in only_path["signals"]))

    def test_nim_prompt_and_rejection_outweigh_runtime_memcpy(self):
        rev={"functions":[{"name":"NimMainModule","calls":[],"strings":[]}],
             "strings":[{"val":"input > "},{"val":"Flag:"},{"val":"Wrong!"}]}
        doc=route(profile={"imports":["memcpy"]},revq=rev)
        validate(doc,"rat.route-result/v2")
        self.assertEqual(doc["decision"]["action"],"rat query func")
        self.assertEqual(doc["decision"]["target"],"NimMainModule")
        self.assertEqual(doc["decision"]["evidence_quality"],"heuristic")
        self.assertNotIn("stack-overwrite-candidate",doc["dimensions"]["vulnerability_surfaces"])
        self.assertIn("checker",doc["leads"])
        self.assertTrue(any(s["kind"]=="overflow-imports" for s in doc["signals"]))
        self.assertIsNone(doc["skill"])

    def test_runtime_does_not_hide_strong_overwrite_or_other_leads(self):
        for marker in ("NimMainModule","runtime.main","__rust_alloc"):
            doc=route(profile={"imports":["memcpy","gets","malloc","free"]},
                      revq={"functions":[{"name":marker}]})
            validate(doc,"rat.route-result/v2")
            self.assertTrue(any(s["kind"]=="runtime-symbols" for s in doc["signals"]))
            self.assertIn("stack-overwrite",doc["leads"])
            self.assertIn("heap-lifetime",doc["leads"])

    def test_unscoped_strings_do_not_invent_a_checker_function(self):
        doc=route(profile={"imports":["memcpy"]},
                  revq={"functions":[{"name":"somewhere"}],"strings":[{"val":"Flag:"},{"val":"Wrong!"}]})
        self.assertNotIn("checker",doc["leads"])
        self.assertIn("stack-overwrite",doc["leads"])

    def test_runtime_name_or_prompt_alone_does_not_prove_a_checker(self):
        for strings in ([],[{"val":"input > "}],[{"val":"Wrong!"}]):
            doc=route(profile={"imports":["memcpy"]},
                      revq={"functions":[{"name":"NimMainModule"}],"strings":strings})
            self.assertNotIn("checker",doc["leads"])
            self.assertIsNone(doc["skill"])

    def test_old_fields_are_rejected_with_regeneration_command(self):
        doc=route(); doc["confidence"]=.5
        with self.assertRaisesRegex(ValidationError,"rat route <bin>"): validate(doc)

    def test_typed_packing_and_checker_both_survive(self):
        rev=rev_checker(); rev.update({"evasion_signal_schema":"rat.evasion-signals/v1","evasion_signals":[{"kind":"packer-section","value":"UPX0","quality":"fact"}]})
        doc=route(profile={"imports":["malloc"]},revq=rev,interesting=[{"func":"check"}])
        self.assertIn("packing",doc["dimensions"]["obstacles"]); self.assertIn("checker",doc["dimensions"]["program_shapes"])

    def test_pe_preserves_independent_vulnerability_evidence_but_limits_actions(self):
        imports=["malloc","free","printf","read","gets"]
        elf=route(profile={"imports":imports},revq={"platform":"elf"})
        pe=route(profile={"imports":imports},revq={"platform":"pe"})
        expected={"heap-lifetime-candidate","format-string-candidate","stack-overwrite-candidate"}
        self.assertEqual(set(elf["dimensions"]["vulnerability_surfaces"]),expected)
        self.assertEqual(set(pe["dimensions"]["vulnerability_surfaces"]),expected)
        for kind in ("heap-imports","format-input-imports","overflow-imports"):
            self.assertTrue(any(signal["kind"] == kind for signal in pe["signals"]))
        self.assertFalse(any(action["query"] == "rat query pwn" for action in pe["next"]))
        self.assertTrue(any(action["query"].endswith("qiling_trace.py") for action in pe["next"]))

    def test_f8_compute_only_imports_do_not_make_pwn_the_sole_recommendation(self):
        # F8: allocator/overflow imports with NO input surface must not let an
        # import-only PWN probe become the lone decision; a competing compute-shape
        # discriminator makes the decision null.
        doc=route(profile={"imports":["malloc","free","memcpy"]},
                  revq={"functions":[{"name":"main","addr":0x401000}],
                        "imports":["malloc","free","memcpy"]},
                  binary_digest="sha256:"+"a"*64)
        validate(doc,"rat.route-result/v2")
        self.assertIsNone(doc["decision"])
        self.assertIn("compute-only-candidate",doc["dimensions"]["program_shapes"])
        self.assertIn("compute-only",doc["leads"])
        queries={a["query"] for a in doc["next"]}
        self.assertIn("rat query pwn",queries)   # the PWN lead is preserved, not deleted
        self.assertIn("rat query func",queries)  # a competing compute-shape probe exists

    def test_f8_input_surface_import_keeps_pwn_recommendation(self):
        # A real input import (read) means not compute-only: the PWN probe can
        # still be the recommendation and no compute-only lead is added.
        doc=route(profile={"imports":["malloc","free","read"]},
                  revq={"functions":[{"name":"main","addr":0x401000}],
                        "imports":["malloc","free","read"]},
                  binary_digest="sha256:"+"b"*64)
        self.assertIsNotNone(doc["decision"])
        self.assertEqual(doc["decision"]["action"],"rat query pwn")
        self.assertNotIn("compute-only-candidate",doc["dimensions"]["program_shapes"])

    def test_f8_strong_overflow_sink_is_an_input_surface_not_compute_only(self):
        # Review follow-up: a STRONG overflow sink (strcpy on argv/env) is itself
        # an attacker-reachable input path. It must NOT be classified compute-only
        # (that would discard a real stack-overflow PWN surface).
        doc=route(profile={"imports":["strcpy","printf"]},
                  revq={"functions":[{"name":"main","addr":0x401000}],
                        "imports":["strcpy","printf"]},
                  binary_digest="sha256:"+"d"*64)
        self.assertNotIn("compute-only-candidate",doc["dimensions"]["program_shapes"])
        self.assertIsNotNone(doc["decision"])
        self.assertEqual(doc["decision"]["action"],"rat query pwn")

    def test_f8_discriminator_absent_when_another_rev_lead_competes(self):
        # compute-only but a checker lead already competes: keep the checker
        # recommendation and do not inject the compute-only discriminator.
        doc=route(profile={"imports":["memcpy"]},
                  revq={"functions":[{"name":"main","addr":0x401000}],
                        "imports":["memcpy"],
                        "strings":[{"val":"Enter the password:"},{"val":"Wrong!"}]},
                  binary_digest="sha256:"+"c"*64)
        self.assertNotIn("compute-only-candidate",doc["dimensions"]["program_shapes"])
        self.assertIsNotNone(doc["decision"])
        self.assertEqual(doc["decision"]["action"],"rat query func")

if __name__ == "__main__": unittest.main()
