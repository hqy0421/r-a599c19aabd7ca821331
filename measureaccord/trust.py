"""Recognition paths and effective withdrawals for one assessment time."""

from collections import defaultdict

from . import metrology


class ScopeLimit(Exception):
    """The evaluator cannot safely deliver a complete result."""


class SearchBudget:
    def __init__(self, limit=100_000):
        self.remaining = limit

    def visit(self, count=1):
        self.remaining -= count
        if self.remaining < 0:
            raise ScopeLimit("assessment exceeds the complete-search budget")


def within(record, at):
    return record["from"] <= at < record["until"]


class Trust:
    def __init__(self, snapshot, acceptor, dimension, at, budget):
        self.acceptor = acceptor
        self.revoked = defaultdict(list)
        for record in snapshot.records["revocations"].values():
            if record["effective_at"] <= at:
                self.revoked[(record["target_kind"], record["target"])].append(record["id"])

        self.edges = defaultdict(list)
        self.edge_by_id = {}
        for record in snapshot.records["recognitions"].values():
            if (record["dimension"] == dimension and within(record, at)
                    and not self.revocation_ids("recognitions", record["id"])):
                self.edges[record["acceptor"]].append(record)
                self.edge_by_id[record["id"]] = record

        self.paths = defaultdict(list)
        pending = [(acceptor, frozenset({acceptor}), ())]
        while pending:
            node, used, path = pending.pop()
            budget.visit()
            self.paths[node].append(path)
            for edge in self.edges[node]:
                issuer = edge["issuer"]
                if issuer not in used:
                    pending.append((issuer, used | {issuer}, (*path, edge["id"])))
        for paths in self.paths.values():
            paths.sort()

    def recognition_paths(self, issuer):
        return self.paths.get(issuer, ())

    def edge_covers_envelope(self, edge_id, envelope):
        """One recognition edge supports a step only if its whole closed range
        covers the pre-certificate signal envelope."""
        edge = self.edge_by_id.get(edge_id)
        if edge is None:
            return False
        interval = metrology.recognition_interval(edge)
        return interval is None or interval.covers(envelope)

    def path_covers_envelope(self, path, envelope):
        """Every level of one recognition chain must cover the same envelope.

        Ranges are never unioned across edges or across parallel authorizations:
        a chain whose edges only cover complementary halves does not qualify.
        """
        return all(self.edge_covers_envelope(edge_id, envelope) for edge_id in path)

    def supporting_paths(self, issuer, envelope):
        return [path for path in self.recognition_paths(issuer)
                if self.path_covers_envelope(path, envelope)]

    def revocation_ids(self, kind, key):
        return sorted(self.revoked.get((kind, key), ()))
