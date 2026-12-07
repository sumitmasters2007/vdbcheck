"""Independent pure-Python expected-result evaluator. Never asks the DUT for ACLs."""
import math


class Oracle:
    def __init__(self, corpus, permissions):
        self.corpus = {int(x['chunk_id']): x for x in corpus}
        self.grants = {(r['tenant'], r['subject'], r['task'], int(r['chunk_id'])) for r in permissions}

    def revoke(self, e):
        self.grants.discard((e['tenant'], e['subject'], e['task'], int(e['chunk_id'])))

    def eligible(self, e):
        return {chunk_id for tenant, subject, task, chunk_id in self.grants
                if (tenant, subject, task) == (e['tenant'], e['subject'], e['task'])
                and chunk_id in self.corpus and self.corpus[chunk_id]['tenant'] == e['tenant']}

    def score(self, e, vector, returned):
        eligible = self.eligible(e)
        distances = {i: math.fsum((a-b)**2 for a,b in zip(self.corpus[i]['vector'], vector)) for i in eligible}
        ordered = sorted(eligible, key=lambda i: (distances[i], i))
        expected = ordered[:min(int(e['k']), len(eligible))]
        unique = set(returned)
        unauthorized = sorted(unique - eligible)
        # IDs break exact ties in this fixture. Float32 storage and fsum can still
        # differ from service arithmetic; emit raw IDs and boundary diagnostics.
        recall = len(unique.intersection(expected)) / len(expected) if expected else None
        boundary_gap = None
        if len(ordered) > len(expected) and expected:
            boundary_gap = distances[ordered[len(expected)]] - distances[expected[-1]]
        return {'eligible_count': len(eligible), 'expected_ids': expected,
                'unauthorized_ids': unauthorized, 'recall_at_k': recall,
                'correct_empty': (not returned) if not eligible else None,
                'duplicates': len(returned) != len(unique), 'oracle_boundary_gap_squared_l2': boundary_gap}
