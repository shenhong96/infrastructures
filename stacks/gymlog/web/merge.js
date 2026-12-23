// Merge rule shared by the app and the homelab server: one document per day, the copy with the larger `u` (last edit time, ms) wins.
(function (root, f) { if (typeof module === 'object' && module.exports) module.exports = f(); else root.GLMerge = f(); })(this, function () {
  const ID_RE = /^\d{4}-\d{2}-\d{2}$/;
  const stamp = d => (d && typeof d.u === 'number' && isFinite(d.u) ? d.u : 0);
  const valid = d => !!d && typeof d === 'object' && typeof d.id === 'string' && ID_RE.test(d.id) &&
    (d.del === true || Array.isArray(d.items));
  // Should `a` replace `b`? Ties keep `b`, so an echo of your own write changes nothing.
  const newer = (a, b) => valid(a) && (!b || stamp(a) > stamp(b));
  // Fold remote docs into the local map (mutated). Returns ids taken from remote and ids where local is newer.
  function mergeRemote(local, docs) {
    const taken = [], localNewer = [];
    for (const r of docs || []) {
      if (!valid(r)) continue;
      const l = local[r.id];
      if (newer(r, l)) { local[r.id] = JSON.parse(JSON.stringify(r)); taken.push(r.id); }
      else if (newer(l, r)) localNewer.push(r.id);
    }
    return { taken, localNewer };
  }
  return { ID_RE, stamp, valid, newer, mergeRemote };
});
