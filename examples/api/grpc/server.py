"""gRPC server with reflection and a planted bug. Stops itself after 15 minutes."""
import os, sys, threading
from concurrent import futures
here = os.path.dirname(os.path.abspath(__file__))
from grpc_tools import protoc
protoc.main(["protoc", f"-I{here}", f"--python_out={here}", f"--grpc_python_out={here}", f"{here}/shop.proto"])
sys.path.insert(0, here)
import grpc, shop_pb2, shop_pb2_grpc
from grpc_reflection.v1alpha import reflection
LOG = open(sys.argv[1], "a", buffering=1)
class Orders(shop_pb2_grpc.OrdersServicer):
    def GetOrder(self, req, ctx):
        LOG.write(f"GetOrder {req.id} auth={'yes' if dict(ctx.invocation_metadata()).get('authorization') else 'no'}\n")
        if req.id < 0: raise RuntimeError("negative id")        # planted: an unhandled error -> UNKNOWN
        return shop_pb2.Order(id=req.id, owner="a")
s = grpc.server(futures.ThreadPoolExecutor(4))
shop_pb2_grpc.add_OrdersServicer_to_server(Orders(), s)
reflection.enable_server_reflection((shop_pb2.DESCRIPTOR.services_by_name["Orders"].full_name, reflection.SERVICE_NAME), s)
s.add_insecure_port("127.0.0.1:8773"); s.start()
threading.Timer(900, lambda: s.stop(0)).start(); s.wait_for_termination()
