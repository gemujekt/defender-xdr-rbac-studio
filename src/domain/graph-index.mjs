export function normalizeSearchText(value) {
  return String(value ?? "")
    .toLocaleLowerCase("en")
    .replace(/[\u2010\u2011\u2012\u2013\u2014]/g, "-")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

export function buildGraphIndex(model, roleNames = new Map()) {
  const nodes = Array.isArray(model?.nodes) ? model.nodes : [];
  const edges = Array.isArray(model?.edges) ? model.edges : [];
  const nodeById = new Map(nodes.map(node => [node.id, node]));
  const neighbors = new Map(nodes.map(node => [node.id, []]));
  for (const edge of edges) {
    if (!nodeById.has(edge.from) || !nodeById.has(edge.to)) continue;
    neighbors.get(edge.from).push(nodeById.get(edge.to));
    neighbors.get(edge.to).push(nodeById.get(edge.from));
  }
  const labels = {role:"Role", assignment:"Assignment", principal:"Assignment target", source:"Data source", scope:"Scope"};
  const searchAliases = {
    assignment:["Assignments", "Assignment"],
    principal:["Assignment targets", "Principal", "Principals"],
    scope:["Scopes", "Scope"]
  };
  return nodes.map(node => {
    const option = `${labels[node.type] || node.type}: ${node.label}${node.refId ? ` (${node.refId})` : ""}`;
    const related = (neighbors.get(node.id) || []).flatMap(item => [item.type, item.label, item.meta, item.refId]);
    const owners = (node.roleIds || []).map(id => roleNames.get(id) || id);
    return {nodeId:node.id, node, option, search:normalizeSearchText([option, ...(searchAliases[node.type] || []), node.meta, node.detail, ...owners, ...related].filter(Boolean).join(" "))};
  }).sort((left, right) => left.option.localeCompare(right.option, "en"));
}

export function graphRelations(model, nodeId) {
  const nodes = Array.isArray(model?.nodes) ? model.nodes : [];
  const edges = Array.isArray(model?.edges) ? model.edges : [];
  const nodeById = new Map(nodes.map(node => [node.id, node]));
  return {
    before:edges.filter(edge => edge.to === nodeId).map(edge => nodeById.get(edge.from)).filter(Boolean),
    after:edges.filter(edge => edge.from === nodeId).map(edge => nodeById.get(edge.to)).filter(Boolean)
  };
}

export function graphRoleIntersections(model) {
  const shared = (model?.nodes || []).filter(node => ["principal", "source", "scope"].includes(node.type) && new Set(node.roleIds || []).size > 1);
  const pairs = new Map();
  for (const node of shared) {
    const ids = [...new Set(node.roleIds)].sort();
    for (let left = 0; left < ids.length; left++) {
      for (let right = left + 1; right < ids.length; right++) {
        const key = `${ids[left]}|${ids[right]}`;
        const entry = pairs.get(key) || {roleIds:[ids[left], ids[right]], nodes:[]};
        entry.nodes.push(node);
        pairs.set(key, entry);
      }
    }
  }
  return [...pairs.values()].sort((left, right) => right.nodes.length - left.nodes.length);
}

// Paths through the combined graph.
//
// Data sources and scopes are shared nodes, so a walk over plain edges would
// lead from one assignment into the scopes of another one. Every edge therefore
// lists the assignments it belongs to: `assignments: [{ id, targets? }]`. `id`
// is the assignment node. `targets` names the assignment targets a scope from an
// access list applies to; without it, the edge applies to every target.

/** Combines two assignment lists of the same edge. An entry for all targets wins. */
export function mergeGraphEdgeAssignments(left, right) {
  const merged = new Map();
  for (const { id, targets } of [...left, ...right]) {
    const known = merged.get(id);
    merged.set(id, !targets || (known && !known.targets) ? { id } : { id, targets: [...new Set([...(known?.targets || []), ...targets])] });
  }
  return [...merged.values()];
}

export const graphEdgeKey = ({ from, to }) => `${from}\u0000${to}`;

// Models without the list: an edge of an assignment belongs to it, an edge
// behind a data source to every assignment that uses the data source.
function pathEdges(model) {
  const nodes = new Map((model?.nodes || []).map(node => [node.id, node]));
  const edges = (model?.edges || []).filter(edge => nodes.has(edge.from) && nodes.has(edge.to));
  const isAssignment = id => nodes.get(id).type === "assignment";
  return {
    nodes,
    edges: edges.map(edge => ({
      ...edge,
      assignments: edge.assignments
        ?? (isAssignment(edge.to) ? [{ id: edge.to }]
          : isAssignment(edge.from) ? [{ id: edge.from }]
            : edges.filter(item => item.to === edge.from && isAssignment(item.from)).map(item => ({ id: item.from })))
    }))
  };
}

/**
 * The complete path of an object: every edge of the assignments it belongs to,
 * and no edge of another assignment. A selected assignment target, or a scope
 * that an access list gives to single targets, limits the path to these targets.
 */
export function graphPath(model, nodeId) {
  const { nodes, edges } = pathEdges(model);
  const nodeIds = new Set([nodeId]), edgeKeys = new Set(), selected = nodes.get(nodeId);
  if (!selected) return { nodeIds, edgeKeys, assignmentIds: new Set() };
  let through = selected.type === "assignment" ? [{ id: nodeId }] : [];
  for (const edge of edges) {
    if (selected.type === "assignment" || (edge.from !== nodeId && edge.to !== nodeId)) continue;
    through = mergeGraphEdgeAssignments(through, selected.type === "principal" ? edge.assignments.map(({ id }) => ({ id, targets: [nodeId] })) : edge.assignments);
  }
  const targetsOf = new Map(through.map(({ id, targets }) => [id, targets]));
  for (const edge of edges) {
    const onPath = edge.assignments.some(({ id, targets }) => {
      if (!targetsOf.has(id)) return false;
      const wanted = targetsOf.get(id);
      if (!wanted) return true;
      if (nodes.get(edge.to).type === "principal") return wanted.includes(edge.to);
      return !targets || targets.some(target => wanted.includes(target));
    });
    if (!onPath) continue;
    edgeKeys.add(graphEdgeKey(edge));
    nodeIds.add(edge.from);
    nodeIds.add(edge.to);
  }
  return { nodeIds, edgeKeys, assignmentIds: new Set(targetsOf.keys()) };
}
