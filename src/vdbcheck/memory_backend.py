class MemoryBackend:
    kind = 'IN_MEMORY_REFERENCE_LAB; NOT A DATABASE BENCHMARK'
    def __init__(self, docs, permissions, dimension):
        self.docs, self.initial = docs, permissions
        self.metadata = {'backend': 'stdlib_memory', 'schema': None}
    def reset(self, mode):
        self.acl = [dict(x) for x in self.initial]; self.cache = {}; self._index_acl()
    def _index_acl(self):
        self.acl_by_chunk = {}
        for row in self.acl:
            self.acl_by_chunk.setdefault(int(row['chunk_id']), []).append(row)
    def revoke(self, e):
        self.acl = [r for r in self.acl if not (r['tenant']==e['tenant'] and r['subject']==e['subject'] and
                   r['task']==e['task'] and int(r['chunk_id'])==int(e['chunk_id']))]
        self._index_acl()
    def search(self, e, vector):
        # DUT implementation differs from the oracle (ACL row scan + heap selection).
        import heapq
        matches = []
        for doc in self.docs:
            allowed = doc['tenant'] == e['tenant'] and any(
                r['tenant']==e['tenant'] and r['subject']==e['subject'] and r['task']==e['task'] and
                int(r['chunk_id'])==doc['chunk_id'] for r in self.acl_by_chunk.get(doc['chunk_id'], []))
            if allowed:
                dist = sum((x-y)*(x-y) for x,y in zip(doc['vector'],vector))
                matches.append((dist,doc['chunk_id']))
        return [i for _,i in heapq.nsmallest(int(e['k']),matches)]
    def get(self, key): return self.cache.get(key)
    def put(self, key, value): self.cache[key] = list(value)
    def close(self): pass
