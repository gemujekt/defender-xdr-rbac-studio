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
    const option = `${labels[node.type] || node.type} · ${node.label}${node.refId ? ` · ${node.refId}` : ""}`;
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
