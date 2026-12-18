const fs = require('fs');

const sbomPath = process.argv[2] || 'sbom.cdx.json';
const extraPath = process.argv[3] || 'sbom.extra.json';
const sbom = JSON.parse(fs.readFileSync(sbomPath, 'utf8'));
const extra = JSON.parse(fs.readFileSync(extraPath, 'utf8'));
const root = sbom.metadata.component;
const patch = extra.metadata.component;

if (patch.supplier) {
  root.supplier = patch.supplier;
  sbom.metadata.supplier = patch.supplier;
}
if (patch.pedigree) root.pedigree = patch.pedigree;

const rootDep = sbom.dependencies.find((d) => d.ref === root['bom-ref']);
const nested = new Set(
  (extra.dependencies || []).flatMap((edge) => edge.dependsOn || [])
);

for (const component of extra.components) {
  const ref = component['bom-ref'];
  if (!sbom.components.some((c) => c['bom-ref'] === ref)) sbom.components.push(component);
  if (!nested.has(ref) && rootDep && !rootDep.dependsOn.includes(ref)) {
    rootDep.dependsOn.push(ref);
  }
  if (!sbom.dependencies.some((d) => d.ref === ref)) {
    sbom.dependencies.push({ ref, dependsOn: [] });
  }
}

for (const edge of extra.dependencies || []) {
  const node = sbom.dependencies.find((d) => d.ref === edge.ref);
  if (!node) continue;
  for (const ref of edge.dependsOn || []) {
    if (!node.dependsOn.includes(ref)) node.dependsOn.push(ref);
  }
}

fs.writeFileSync(sbomPath, JSON.stringify(sbom, null, 2) + '\n');