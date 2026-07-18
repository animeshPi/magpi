import queue
import threading
import time
import uuid
from concurrent import futures

import grpc

import alert_pb2
import alert_pb2_grpc
import db

# agent_id -> outgoing command queue
agents: dict[str, "queue.Queue"] = {}
agents_lock = threading.Lock()

POSTGRES_CONNINFO = "postgresql://magpi:raptor@localhost:5432/magpi"


class AlertServiceServicer(alert_pb2_grpc.AlertServiceServicer):
    def StreamAlerts(self, request_iterator, context):
        count = 0
        for alert in request_iterator:
            count += 1
            print(
                f"[ALERT:{alert.severity}] agent={alert.agent_id} rule={alert.rule} "
                f"pid={alert.pid} ppid={alert.ppid} comm={alert.comm} "
                f"filename={alert.filename} msg={alert.message}"
            )
            db.insert_alert(alert)
        return alert_pb2.Ack(success=True, message=f"received {count} alerts")

    def CommandChannel(self, request_iterator, context):
        agent_id_holder = {"id": None}
        q: "queue.Queue" = queue.Queue()

        def reader():
            for signal in request_iterator:
                agent_id_holder["id"] = signal.agent_id
                with agents_lock:
                    agents[signal.agent_id] = q
                db.upsert_agent(signal.agent_id, signal.hostname)
                print(f"[agent] registered: {signal.agent_id} ({signal.hostname})")

        threading.Thread(target=reader, daemon=True).start()

        try:
            while context.is_active():
                try:
                    command = q.get(timeout=1)
                except queue.Empty:
                    continue
                yield command
        finally:
            agent_id = agent_id_holder["id"]
            if agent_id:
                with agents_lock:
                    agents.pop(agent_id, None)
                print(f"[agent] disconnected: {agent_id}")

    def ReportCommandResult(self, request, context):
        status = "SUCCESS" if request.status == alert_pb2.CommandResult.SUCCESS else "FAILED"
        print(f"[command result] id={request.command_id} status={status} error={request.error}")
        # NOTE: CommandResult has no agent_id field yet, so we can't attribute
        # this to a specific agent in the DB. Passing "unknown" for now -
        # see README for the planned proto fix.
        db.insert_command_result("unknown", request)
        return alert_pb2.Ack(success=True, message="ack")


def input_loop():
    print("Type a pid to send KILL_PROCESS to it (or 'agents' to list connected agents):")
    while True:
        try:
            line = input("> ").strip()
        except EOFError:
            break

        if not line:
            continue

        if line == "agents":
            with agents_lock:
                print(f"connected agents: {list(agents.keys())}")
            continue

        try:
            pid = int(line)
        except ValueError:
            print("enter a pid (integer) or 'agents'")
            continue

        with agents_lock:
            if not agents:
                print("no agents connected")
                continue
            for agent_id, q in agents.items():
                command = alert_pb2.Command(
                    command_id=str(uuid.uuid4()),
                    type=alert_pb2.Command.KILL_PROCESS,
                    process=alert_pb2.ProcessTarget(pid=pid, start_time_ns=0),
                )
                q.put(command)
                print(f"sent KILL_PROCESS(pid={pid}) to {agent_id}")


def serve():
    db.init_pool(POSTGRES_CONNINFO)

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=10))
    alert_pb2_grpc.add_AlertServiceServicer_to_server(AlertServiceServicer(), server)
    server.add_insecure_port("[::]:50051")
    server.start()
    print("magpi-server listening on :50051")

    threading.Thread(target=input_loop, daemon=True).start()

    try:
        server.wait_for_termination()
    except KeyboardInterrupt:
        server.stop(0)


if __name__ == "__main__":
    serve()
