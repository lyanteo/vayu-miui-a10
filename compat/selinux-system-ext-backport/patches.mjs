// Exact-context edits to the pinned Q files. R defines the new paths and order.
// All surrounding Q logic, exported interfaces and existing fallbacks stay in
// the actual source units; these are not replacement implementations.
export function replacements(id) {
  const changes = [];
  const add = (name, before, after, reference) => changes.push({ name, before, after, reference });
  if (id === 'q-init') {
    add('read-system-ext-hash', '    std::string actual_product_id;\n',
      '    std::string actual_system_ext_id;\n'
      + '    if (!ReadFirstLine("/system_ext/etc/selinux/system_ext_sepolicy_and_mapping.sha256",\n'
      + '                       &actual_system_ext_id)) {\n'
      + '        PLOG(INFO) << "Failed to read "\n'
      + '                      "/system_ext/etc/selinux/system_ext_sepolicy_and_mapping.sha256";\n'
      + '        return false;\n    }\n    std::string actual_product_id;\n', 'r-init:238-244');
    add('read-system-ext-precompiled-companion', '    std::string precompiled_product_id;\n',
      '    std::string precompiled_system_ext_id;\n'
      + '    std::string precompiled_system_ext_sha256 = *file + ".system_ext_sepolicy_and_mapping.sha256";\n'
      + '    if (!ReadFirstLine(precompiled_system_ext_sha256.c_str(), &precompiled_system_ext_id)) {\n'
      + '        PLOG(INFO) << "Failed to read " << precompiled_system_ext_sha256;\n'
      + '        file->clear();\n        return false;\n    }\n    std::string precompiled_product_id;\n', 'r-init:260-266');
    add('compare-system-ext-hash', '    if (actual_plat_id.empty() || actual_plat_id != precompiled_plat_id ||\n        actual_product_id.empty() || actual_product_id != precompiled_product_id) {',
      '    if (actual_plat_id.empty() || actual_plat_id != precompiled_plat_id ||\n'
      + '        actual_system_ext_id.empty() || actual_system_ext_id != precompiled_system_ext_id ||\n'
      + '        actual_product_id.empty() || actual_product_id != precompiled_product_id) {', 'r-init:274-276');
    add('optional-system-ext-cil-and-mapping', '    std::string product_policy_cil_file("/product/etc/selinux/product_sepolicy.cil");\n',
      '    std::string system_ext_policy_cil_file("/system_ext/etc/selinux/system_ext_sepolicy.cil");\n'
      + '    if (access(system_ext_policy_cil_file.c_str(), F_OK) == -1) {\n'
      + '        system_ext_policy_cil_file.clear();\n    }\n\n'
      + '    std::string system_ext_mapping_file("/system_ext/etc/selinux/mapping/" + vend_plat_vers +\n'
      + '                                        ".cil");\n'
      + '    if (access(system_ext_mapping_file.c_str(), F_OK) == -1) {\n'
      + '        system_ext_mapping_file.clear();\n    }\n\n'
      + '    std::string product_policy_cil_file("/product/etc/selinux/product_sepolicy.cil");\n', 'r-init:361-370');
    add('append-system-ext-before-product', '    if (!product_policy_cil_file.empty()) {\n',
      '    if (!system_ext_policy_cil_file.empty()) {\n'
      + '        compile_args.push_back(system_ext_policy_cil_file.c_str());\n    }\n'
      + '    if (!system_ext_mapping_file.empty()) {\n'
      + '        compile_args.push_back(system_ext_mapping_file.c_str());\n    }\n'
      + '    if (!product_policy_cil_file.empty()) {\n', 'r-init:420-425');
  } else if (['q-platform', 'q-services'].includes(id)) {
    add('capacity-five-partitions', "// For 'system', 'product' (optional), 'vendor' (mandatory) and/or 'odm' (optional).\n#define MAX_FILE_CONTEXT_SIZE 4\n",
      "// For 'system', 'system_ext' (optional), 'product' (optional), 'vendor' (mandatory)\n// and/or 'odm' (optional).\n#define MAX_FILE_CONTEXT_SIZE 5\n", `${id === 'q-platform' ? 'r-platform' : 'r-services'}:capacity`);
    const kinds = id === 'q-platform' ? ['file', 'prop', 'seapp'] : ['service', 'hwservice'];
    for (const kind of kinds) {
      const seapp = kind === 'seapp';
      const name = seapp ? 'seapp_contexts' : `seopts_${kind}`;
      const context = kind === 'prop' ? 'property' : kind;
      const declaration = seapp ? 'static char const * const' : 'static const struct selinux_opt';
      const entry = part => seapp
        ? `\t"/${part}/etc/selinux/${part}_${context}_contexts",\n\t"/${part}_${context}_contexts"\n`
        : `    { SELABEL_OPT_PATH, "/${part}/etc/selinux/${part}_${context}_contexts" },\n    { SELABEL_OPT_PATH, "/${part}_${context}_contexts" }\n`;
      const product = `${declaration} ${name}_product[] = {\n`;
      add(`${kind}-system-ext-paths`, product,
        `${declaration} ${name}_system_ext[] = {\n${entry('system_ext')}};\n${product}`,
        kind === 'prop' ? 'Q property-reader structure; r-property-service system_ext property paths' : `${id === 'q-platform' ? 'r-platform' : 'r-services'}:${kind}`);
      const indent = seapp ? '\t' : '    ';
      const loop = part => `${indent}for (i = 0; i < ARRAY_SIZE(${name}_${part}); i++) {\n`
        + `${indent.repeat(2)}if (access(${name}_${part}[i]${seapp ? '' : '.value'}, R_OK) != -1) {\n`
        + `${indent.repeat(3)}${seapp ? 'seapp_contexts_files[files_len++]' : `${name === 'seopts_hwservice' ? 'seopts_service' : name}[size++]`} = ${name}_${part}[i];\n`
        + `${indent.repeat(3)}break;\n${indent.repeat(2)}}\n${indent}}\n`;
      add(`${kind}-system-ext-order`, loop('product'), loop('system_ext') + loop('product'),
        kind === 'prop' ? 'Q property-reader loop; R path order system/system_ext/product/vendor/odm' : `${id === 'q-platform' ? 'r-platform' : 'r-services'}:${kind}-loop`);
    }
  } else if (id === 'q-property-service') {
    const vendor = '        if (!LoadPropertyInfoFromFile("/vendor/etc/selinux/vendor_property_contexts",\n';
    add('serialized-property-partition-reader', vendor,
      '        if (access("/system_ext/etc/selinux/system_ext_property_contexts", R_OK) != -1) {\n'
      + '            LoadPropertyInfoFromFile("/system_ext/etc/selinux/system_ext_property_contexts",\n'
      + '                                     &property_infos);\n        }\n' + vendor, 'r-property-service:951-954');
    const legacy = '        if (!LoadPropertyInfoFromFile("/vendor_property_contexts", &property_infos)) {\n';
    add('serialized-property-root-reader', legacy,
      '        LoadPropertyInfoFromFile("/system_ext_property_contexts", &property_infos);\n' + legacy, 'r-property-service:972');
  } else throw new Error(`No source patch recipe: ${id}`);
  return changes;
}
