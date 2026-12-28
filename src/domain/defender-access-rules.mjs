/**
 * Rules of Microsoft Defender that no export states: which permission includes
 * another one, what an Entra role means in Defender, and which Entra roles
 * reach every device. All access statements take these rules from here.
 *
 * Reviewed against Microsoft Learn on 2026-12-28:
 * - Included permissions:
 *   https://learn.microsoft.com/en-us/defender-xdr/custom-permissions-details
 *   https://learn.microsoft.com/en-us/defender-xdr/compare-rbac-roles#microsoft-sentinel
 * - Entra roles with Defender permissions:
 *   https://learn.microsoft.com/en-us/defender-xdr/compare-rbac-roles#microsoft-entra-global-roles-access
 *   https://learn.microsoft.com/en-us/defender-cloud-apps/manage-admins
 * - All built-in Entra roles and their template IDs:
 *   https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference
 * - Entra roles and device groups:
 *   https://learn.microsoft.com/en-us/defender-endpoint/rbac
 */

const inclusion = (permissionId, includes, level = "manage", dataSources = null) => Object.freeze({
  permissionId, includes, level, dataSources: dataSources && Object.freeze(dataSources)
});

/**
 * `level` is the level of the included permission. `dataSources` limits where
 * the inclusion applies; null means wherever the including permission applies.
 */
export const PERMISSION_INCLUSIONS = Object.freeze([
  inclusion("sec.actions.hard", "sec.actions.soft"),
  inclusion("sec.actions.hard", "sec.actions.query"),
  inclusion("sec.actions.soft", "sec.actions.query"),
  inclusion("sec.approve.hard", "sec.approve.soft"),
  // Authorization (read) and Authorization (manage) both give this read access.
  inclusion("auth.authorization", "sec.data.basic", "read", ["sentinel"])
]);

const LEVELS = new Set(["read", "manage", "read-manage"]);
const includesLevel = (level, wanted) => LEVELS.has(level) && (wanted === "read" || level !== "read");

/**
 * Lists the permissions of a role that it only has because another one includes
 * them. `permissions` is the stored record { permissionId: level }; it is never
 * changed. A permission that the role names itself is not repeated.
 */
export function includedPermissions(permissions) {
  const included = new Map();
  for (const rule of PERMISSION_INCLUSIONS) {
    const origin = permissions?.[rule.permissionId];
    // Authorization includes read access at every level, the actions only at “manage”.
    if (!includesLevel(origin, rule.level) || includesLevel(permissions[rule.includes], rule.level) || included.has(rule.includes)) continue;
    included.set(rule.includes, { permissionId: rule.includes, level: rule.level, dataSources: rule.dataSources, impliedBy: { permissionId: rule.permissionId, level: origin } });
  }
  return [...included.values()];
}

/**
 * The included permissions of a whole role, for views that show a role without
 * an assignment: [{ id, level, impliedBy: { permissionId, level }, dataSources }].
 * `dataSources` names where the inclusion applies, null means everywhere. The
 * mapping of an Entra role already lists everything, so it has none.
 */
export function includedRolePermissions(role, catalog = null) {
  if (!role || role.source === "entra" || catalog?.entraMapping(role)) return [];
  return includedPermissions(role.permissions).filter(item => !catalog || catalog.permissionSources(item.permissionId))
    .map(({ permissionId, level, impliedBy, dataSources }) => ({ id: permissionId, level, impliedBy, dataSources }))
    .sort((left, right) => left.id < right.id ? -1 : 1);
}

const GLOBAL_ADMINISTRATOR = "62e90394-69f5-4237-9190-012177145e10";
const SECURITY_ADMINISTRATOR = "194ae4cb-b126-40b2-bd5b-6091b380977d";

/** Entra roles whose Defender permissions Microsoft documents and the catalog maps. */
export const ENTRA_ROLES_WITH_MAPPING = Object.freeze({
  "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
  "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
  "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f": "Security Operator",
  "5d6b6bb7-de71-4623-b4af-96380a352509": "Security Reader",
  "f2ef992c-3afb-46b9-b7cf-a126ee74c451": "Global Reader",
  "58f930cc-fcf4-4152-852c-1d7dbf502139": "Entra SOC Identity Responder",
  "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
  "f28a1f50-f6e7-4571-818b-6a12f2af6b6c": "SharePoint Administrator",
  "17315797-102d-40b4-93e0-432062caca18": "Compliance Administrator",
  "e6d1a23a-da11-4be4-9570-befc86d067a7": "Compliance Data Administrator",
  "f023fd81-a637-4b56-95fd-791ac0226033": "Service Support Administrator",
  "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
  "729827e3-9c14-49f7-bb1b-9608f156bbb8": "Helpdesk Administrator"
});

/**
 * Mapped roles that Microsoft also lists with built-in access in Defender for
 * Cloud Apps. The mapping to Unified RBAC permissions does not cover that access:
 * https://learn.microsoft.com/en-us/defender-cloud-apps/manage-admins
 */
const ENTRA_ROLES_WITH_CLOUD_APPS_ACCESS = Object.freeze({
  [GLOBAL_ADMINISTRATOR]: "Global Administrator",
  [SECURITY_ADMINISTRATOR]: "Security Administrator",
  "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f": "Security Operator",
  "5d6b6bb7-de71-4623-b4af-96380a352509": "Security Reader",
  "f2ef992c-3afb-46b9-b7cf-a126ee74c451": "Global Reader",
  "17315797-102d-40b4-93e0-432062caca18": "Compliance Administrator",
  "e6d1a23a-da11-4be4-9570-befc86d067a7": "Compliance Data Administrator"
});

/** Of these, the roles that only read there. */
const ENTRA_ROLES_READING_CLOUD_APPS = new Set(["5d6b6bb7-de71-4623-b4af-96380a352509", "f2ef992c-3afb-46b9-b7cf-a126ee74c451"]);

/**
 * Entra roles that work in Defender, but outside the documented mapping to
 * Unified RBAC permissions, with the data sources they reach. Microsoft calls
 * the Fabric Administrator “PBI Admin” there. Defender for Identity follows the
 * permissions of Defender for Cloud Apps.
 */
export const ENTRA_ROLES_WITH_UNMAPPED_EFFECT = Object.freeze({
  "892c5842-a9a6-463a-8041-72aa08ca3cf6": Object.freeze({ name: "Cloud App Security Administrator", dataSources: Object.freeze(["cloudApps", "identity"]) }),
  "a9ea8996-122f-4c74-9520-8edcd192826c": Object.freeze({ name: "Fabric Administrator", dataSources: Object.freeze(["cloudApps", "identity"]) })
});

/** Entra roles that work in attack simulation training only. No Unified RBAC permission covers it. */
export const ENTRA_ROLES_FOR_ATTACK_SIMULATION = Object.freeze({
  "c430b396-e693-46cc-96f3-db01bf8bb62a": "Attack Simulation Administrator",
  "9c6df0f2-1e7c-4dc3-b195-66dfbd24aa8f": "Attack Payload Author"
});

/** All other built-in Entra roles. Microsoft documents no Defender permission for them. */
export const ENTRA_ROLES_WITHOUT_DEFENDER_EFFECT = Object.freeze({
  "db506228-d27e-4b7d-95e5-295956d6615f": "Agent ID Administrator",
  "adb2368d-a9be-41b5-8667-d96778e081b0": "Agent ID Developer",
  "6b942400-691f-4bf0-9d12-d8a254a2baf5": "Agent Registry Administrator",
  "d2562ede-74db-457e-a7b6-544e236ebb61": "AI Administrator",
  "1fe13547-53f6-408d-ac04-7f8eed167b38": "AI Reader",
  "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
  "cf1c38e5-3621-4004-a7cb-879624dced7c": "Application Developer",
  "58a13ea3-c632-46ae-9ee0-9c0d43cd7f3d": "Attribute Assignment Administrator",
  "ffd52fa5-98dc-465c-991d-fc073eb59f8f": "Attribute Assignment Reader",
  "8424c6f0-a189-499e-bbd0-26c1753c96d4": "Attribute Definition Administrator",
  "1d336d2c-4ae8-42ef-9711-b3604ce3fc2c": "Attribute Definition Reader",
  "5b784334-f94b-471a-a387-e7219fc49ca2": "Attribute Log Administrator",
  "9c99539d-8186-4804-835f-fd51ef9e2dcd": "Attribute Log Reader",
  "ecb2c6bf-0ab6-418e-bd87-7986f8d63bbe": "Attribute Provisioning Administrator",
  "422218e4-db15-4ef9-bbe0-8afb41546d79": "Attribute Provisioning Reader",
  "c4e39bd9-1100-46d3-8c65-fb160da0071f": "Authentication Administrator",
  "25a516ed-2fa0-40ea-a2d0-12923a21473a": "Authentication Extensibility Administrator",
  "0b00bede-4072-4d22-b441-e7df02a1ef63": "Authentication Extensibility Password Administrator",
  "0526716b-113d-4c15-b2c8-68e3c22b9f80": "Authentication Policy Administrator",
  "e3973bdf-4987-49ae-837a-ba8e231c7286": "Azure DevOps Administrator",
  "7495fdc4-34c4-4d15-a289-98788ce399fd": "Azure Information Protection Administrator",
  "aaf43236-0c0d-4d5f-883a-6955382ac081": "B2C IEF Keyset Administrator",
  "3edaf663-341e-4475-9f94-5c398ef6c070": "B2C IEF Policy Administrator",
  "b0f54661-2d74-4c50-afa3-1ec803f12efe": "Billing Administrator",
  "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
  "7698a772-787b-4ac8-901f-60d6b08affd2": "Cloud Device Administrator",
  "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
  "fc8ad4e2-40e4-4724-8317-bcda7503ecbf": "Customer Delegated Admin Relationship Administrator",
  "5c4f9dcd-47dc-4cf7-8c9a-9e4207cbfc91": "Customer Lockbox Access Approver",
  "38a96431-2bdf-4b4c-8b6e-5d3d8abac1a4": "Desktop Analytics Administrator",
  "88d8e3e3-8f55-4a1e-953a-9b9898b8876b": "Directory Readers",
  "d29b2b05-8046-44ba-8758-1e26182fcf32": "Directory Synchronization Accounts",
  "9360feb5-f418-4baa-8175-e2a00bac4301": "Directory Writers",
  "8329153b-31d0-4727-b945-745eb3bc5f31": "Domain Name Administrator",
  "e93e3737-fa85-474a-aee4-7d3fb86510f3": "Dragon Administrator",
  "44367163-eba1-44c3-98af-f5787879f96a": "Dynamics 365 Administrator",
  "963797fb-eb3b-4cde-8ce3-5878b3f32a3f": "Dynamics 365 Business Central Administrator",
  "3f1acade-1e04-4fbc-9b69-f0302cd84aef": "Edge Administrator",
  "b6a27b2b-f905-4b2e-81b5-0d90e0ef1fdb": "Entra Backup Administrator",
  "f42252d9-5400-4d7b-b9ef-cc582dbb8577": "Entra Backup Reader",
  "49eb8f75-97e9-4e37-9b2b-6c3ebfcffa31": "Exchange Backup Administrator",
  "31392ffb-586c-42d1-9346-e59415a2cc4e": "Exchange Recipient Administrator",
  "dd13091a-6207-4fc0-82ba-3641e056ab95": "Extended Directory User Administrator",
  "6e591065-9bad-43ed-90f3-e9424366d2f0": "External ID User Flow Administrator",
  "0f971eea-41eb-4569-a71e-57bb8a3eff1e": "External ID User Flow Attribute Administrator",
  "be2f45a1-457d-42af-a067-6ec1fa63bc45": "External Identity Provider Administrator",
  "ac434307-12b9-4fa1-a708-88bf58caabc1": "Global Secure Access Administrator",
  "843318fb-79a6-4168-9e6f-aa9a07481cc4": "Global Secure Access Log Reader",
  "fdd7a751-b60b-444a-984c-02652fe8fa1c": "Groups Administrator",
  "95e79109-95c0-4d8e-aee3-d01accf2d47b": "Guest Inviter",
  "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2": "Hybrid Identity Administrator",
  "45d8d3c5-c802-45c6-b32a-1d70b5e1e86e": "Identity Governance Administrator",
  "eb1f4a8d-243a-41f0-9fbd-c7cdf6c5ef7c": "Insights Administrator",
  "25df335f-86eb-4119-b717-0ff02de207e9": "Insights Analyst",
  "31e939ad-9672-4796-9c2e-873181342d2d": "Insights Business Leader",
  "3a2c62db-5318-420d-8d74-23affee5d9d5": "Intune Administrator",
  "2ea5ce4c-b2d8-4668-bd81-3680bd2d227a": "IoT Device Administrator",
  "74ef975b-6605-40af-a5d2-b9539d836353": "Kaizala Administrator",
  "b5a8dcf3-09d5-43a9-a639-8e29ef291470": "Knowledge Administrator",
  "744ec460-397e-42ad-a462-8b3f9747a02c": "Knowledge Manager",
  "4d6ac14f-3453-41d0-bef9-a3e0c569773a": "License Administrator",
  "59d46f88-662b-457b-bceb-5c3809e5908f": "Lifecycle Workflows Administrator",
  "ac16e43d-7b2d-40e0-ac05-243ff356ab5b": "Message Center Privacy Reader",
  "790c1fb9-7f7d-4f88-86a1-ef1f95c05c1b": "Message Center Reader",
  "1707125e-0aa2-4d4d-8655-a7c786c76a25": "Microsoft 365 Backup Administrator",
  "8c8b803f-96e1-4129-9349-20738d9f9652": "Microsoft 365 Migration Administrator",
  "9f06204d-73c1-4d4c-880a-6edb90606fd8": "Microsoft Entra Joined Device Local Administrator",
  "ee67aa9c-e510-4759-b906-227085a7fd4d": "Microsoft Graph Data Connect Administrator",
  "1501b917-7653-4ff9-a4b5-203eaf33784f": "Microsoft Hardware Warranty Administrator",
  "281fe777-fb20-4fbb-b7a3-ccebce5b0d96": "Microsoft Hardware Warranty Specialist",
  "d37c8bed-0711-4417-ba38-b4abe66ce4c2": "Network Administrator",
  "2b745bdf-0803-4d80-aa65-822c4493daac": "Office Apps Administrator",
  "92ed04bf-c94a-4b82-9729-b799a7a4c178": "Organizational Branding Administrator",
  "9d70768a-0cbc-4b4c-aea3-2e124b2477f4": "Organizational Data Source Administrator",
  "e48398e2-f4bb-4074-8f31-4586725e205b": "Organizational Messages Approver",
  "507f53e4-4e52-4077-abd3-d2e1558b6ea2": "Organizational Messages Writer",
  "4ba39ca4-527c-499a-b93d-d9b492c50246": "Partner Tier1 Support",
  "e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8": "Partner Tier2 Support",
  "966707d0-3269-4727-9be2-8c3a10f19b9d": "Password Administrator",
  "024906de-61e5-49c8-8572-40335f1e0e10": "People Administrator",
  "af78dc32-cf4d-46f9-ba4e-4428526346b5": "Permissions Management Administrator",
  "78b0ccd1-afc2-4f92-9116-b41aedd09592": "Places Administrator",
  "11648597-926c-4cf3-9c36-bcebb0ba8dcc": "Power Platform Administrator",
  "644ef478-e28f-4e28-b9dc-3fdde9aa0b1f": "Printer Administrator",
  "e8cef6f1-e4bd-4ea8-bc07-4b8d950f4477": "Printer Technician",
  "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
  "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
  "3f04f91a-4ad7-4bd3-bcfa-49882ea1a88a": "Purview Workload Content Administrator",
  "e07494ad-1654-4dd2-922e-6f81a71bf00f": "Purview Workload Content Reader",
  "02d5655b-c1cf-4e5f-98da-5fb919085bf6": "Purview Workload Content Writer",
  "4a5d8f65-41da-4de4-8968-e035b65339cf": "Reports Reader",
  "c0c46a03-c257-4f91-ab71-3c7e59c89d97": "Resource Policy Administrator",
  "1dae4b79-8aea-40ab-9ad0-30d3ab1fa9c1": "Resource Policy Evaluator",
  "311877b7-9a2e-4337-81c2-068a250eaa22": "Resource Policy Reader",
  "0964bb5e-9bdb-4d7b-ac29-58e794862a40": "Search Administrator",
  "8835291a-918c-4fd7-a9ce-faa49f0cf7d9": "Search Editor",
  "99009c4a-3b3f-4957-82a9-9d35e12db77e": "SharePoint Advanced Management Administrator",
  "9d3e04ba-3ee4-4d1b-a3a7-9aef423a09be": "SharePoint Backup Administrator",
  "1a7d78b6-429f-476b-b8eb-35fb715fffd4": "SharePoint Embedded Administrator",
  "75941009-915a-4869-abe7-691bff18279e": "Skype for Business Administrator",
  "69091246-20e8-4a56-aa4d-066075b2a7a8": "Teams Administrator",
  "baf37b3a-610e-45da-9e62-d9d1e5e8914b": "Teams Communications Administrator",
  "f70938a0-fc10-4177-9e90-2178f8765737": "Teams Communications Support Engineer",
  "fcf91098-03e3-41a9-b5ba-6f0ec8188a12": "Teams Communications Support Specialist",
  "3d762c5a-1b6c-493f-843e-55a3b42923d4": "Teams Devices Administrator",
  "2fe872fb-daa8-4afc-8f6c-53c4565cfef4": "Teams External Collaboration Administrator",
  "1076ac91-f3d9-41a7-a339-dcdf5f480acc": "Teams Reader",
  "aa38014f-0993-46e9-9b45-30501a20909d": "Teams Telephony Administrator",
  "112ca1a2-15ad-4102-995e-45b0bc479a6a": "Tenant Creator",
  "1981f584-96e9-4a6f-95b0-f522373f8fae": "Tenant Governance Administrator",
  "e0a4caa6-fe82-443f-b92f-d87341d17b2e": "Tenant Governance Reader",
  "b8e31d83-1534-480f-9b10-0338ded51b7e": "Tenant Governance Relationship Administrator",
  "124577f8-48ed-456a-839f-13b419002e33": "Tenant Governance Relationship Reader",
  "75934031-6c7e-415a-99d7-48dbd49e875e": "Usage Summary Reports Reader",
  "27460883-1df1-4691-b032-3b79643e5e63": "User Experience Success Manager",
  "e300d9e7-4a2b-4295-9eff-f1c78b36cc98": "Virtual Visits Administrator",
  "0ec3f692-38d6-4d14-9e69-0377ca7797ad": "Viva Glint Tenant Administrator",
  "92b086b3-e367-4ef2-b869-1de128fb986e": "Viva Goals Administrator",
  "87761b17-1ed2-4af3-9acd-92a150038160": "Viva Pulse Administrator",
  "11451d60-acb2-45eb-a7d6-43d0f0125c13": "Windows 365 Administrator",
  "32696413-001a-46ae-978c-ce0f6b3620d2": "Windows Update Deployment Administrator",
  "810a2642-a034-447f-a5e8-41beaa378541": "Yammer Administrator",
  // Not in the table of all roles, but described with these template IDs under
  // https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference#roles-not-shown-in-the-portal
  "00cf5c54-4693-4f59-a0ac-ab79ef0a974d": "Microsoft 365 Support Engineer",
  "d24aef57-1500-4070-84db-2666f29cf966": "Modern Commerce Administrator"
});

const text = value => typeof value === "string" ? value.trim() : "";

// The ID of a built-in role definition is its template ID.
function templateIdOf(role, lists) {
  const ids = [role?.templateId, role?.externalId].map(value => text(value).toLowerCase()).filter(Boolean);
  return ids.find(id => lists.some(list => Object.hasOwn(list, id))) ?? null;
}

function isBuiltIn(role) {
  const stated = role?.raw?.isBuiltIn ?? role?.isBuiltIn;
  if (typeof stated === "boolean") return stated;
  return /^built-in role\b/iu.test(text(role?.category)) ? true : /^custom role\b/iu.test(text(role?.category)) ? false : null;
}

/**
 * What the application knows about an Entra role in Defender:
 * "mapped": the catalog lists its permissions. "none": Microsoft documents no
 * Defender permission. "unmapped": it works in Defender, but the permissions are
 * not known; `dataSources` names where, null means anywhere. "custom": an own
 * Entra role. "unresolved": its definition is not in the data state.
 * "unlisted": a built-in role without a source here, for example a newer one or one
 * that Microsoft does not document.
 */
export function entraRoleEffect(role) {
  if (role?.unresolvedDefinition === true) return { status: "unresolved", dataSources: null };
  const id = templateIdOf(role, [ENTRA_ROLES_WITH_MAPPING, ENTRA_ROLES_WITH_UNMAPPED_EFFECT, ENTRA_ROLES_FOR_ATTACK_SIMULATION, ENTRA_ROLES_WITHOUT_DEFENDER_EFFECT]);
  if (id && Object.hasOwn(ENTRA_ROLES_WITH_MAPPING, id)) return { status: "mapped", dataSources: null };
  if (id && Object.hasOwn(ENTRA_ROLES_WITH_UNMAPPED_EFFECT, id)) return { status: "unmapped", dataSources: [...ENTRA_ROLES_WITH_UNMAPPED_EFFECT[id].dataSources] };
  if (id) return { status: "none", dataSources: [], ...(Object.hasOwn(ENTRA_ROLES_FOR_ATTACK_SIMULATION, id) ? { area: "attack-simulation" } : {}) };
  const builtIn = isBuiltIn(role);
  return { status: builtIn === true ? "unlisted" : builtIn === false ? "custom" : "unmapped", dataSources: null };
}

/** Does Microsoft list this mapped role with built-in access in Defender for Cloud Apps, if needed to manage there? */
export function hasCloudAppsAccess(role, { manage = false } = {}) {
  const id = templateIdOf(role, [ENTRA_ROLES_WITH_CLOUD_APPS_ACCESS]);
  return id !== null && !(manage && ENTRA_ROLES_READING_CLOUD_APPS.has(id));
}

/**
 * Microsoft documents access to all devices, whatever their device group, only
 * for the administrators that Defender for Endpoint makes its own global
 * administrators. Every other Entra role may need more configuration.
 */
export function reachesEveryDevice(role) {
  const administrators = { [GLOBAL_ADMINISTRATOR]: true, [SECURITY_ADMINISTRATOR]: true };
  return templateIdOf(role, [administrators]) !== null;
}
