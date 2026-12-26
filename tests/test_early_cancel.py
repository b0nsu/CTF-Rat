import os, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__),"..","bin"))
from ratlib.orchestration import DEFAULT_BUDGET, enter, finish_phase, invalidate, start_task
from ratlib.artifact import put_bytes
from ratlib.state_v2 import Stream
from tests.direct_evidence_helper import direct_evidence_envelope
def contract(allowed): return {"schema":"rat.role-contract/v1","role":"hypothesis","phase":"solve-P2","objective":"cancel","allowed_inputs":[allowed],"required_outputs":[],"forbidden_actions":[],"state_write_scope":[],"capabilities":{"network_write":False,"repository_write":False,"evidence_promote":False},"budgets":dict(DEFAULT_BUDGET),"stop_conditions":["budget"]}
class EarlyCancelTests(unittest.TestCase):
 def test_invalidation_terminates_registered_process_group(self):
  with tempfile.TemporaryDirectory() as d:
   enter(d,"solve-P0"); finish_phase(d,"solve-P0"); enter(d,"solve-P1"); finish_phase(d,"solve-P1"); cp=enter(d,"solve-P2")
   stream=Stream(d); evidence_digest=direct_evidence_envelope(root=stream.root,producer="gdbq",measurement=b"measurement:e",summary="e")
   task_input=put_bytes(b"x",kind="task-input",media_type="text/plain",logical_name="x",root=stream.root)["digest"]
   stream.append("observation.recorded",{"observation_id":"e","quality":{"level":"direct"},"validity":{"state":"active"},"evidence":[evidence_digest]})
   child=subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)"],start_new_session=True)
   self.addCleanup(lambda: child.poll() is None and child.kill())
   task=start_task(d,contract(task_input),checkpoint_id=cp["checkpoint_id"],inputs=[task_input],dependencies=["e"],child_pid=child.pid)
   invalidate(d,["e"],"bad evidence"); child.wait(timeout=3)
   self.assertIsNotNone(child.poll())
