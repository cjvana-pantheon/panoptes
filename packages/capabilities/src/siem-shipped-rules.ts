import { canonicalHash } from '@panoptes/core';

/**
 * Every version of a built-in rule that shipped before siem_correlation_rules had builtin_base.
 * Those releases store a copy of a rule without its base: before an upgrade, while old and new
 * instances run side by side, and after a rollback. The list is complete, because later releases
 * store the base.
 */
const SHIPPED_WITHOUT_BASE = new Set([
  // siem:cloud_public_bucket_exposure
  'd4f73028a8fcbabbaaf9b88bcb09da67406148426d51b2abedcf0bbc47c25e3e',
  // siem:cloudtrail_iam_escalation_and_trail_stop
  '8d78fbb60b846aa7bd8edfde15a7ed9bd624893d4585341984e4da419b62c20f',
  // siem:cloudtrail_root_console_login
  'ad60658ed27ea0b34d204ce168fce66f5fb33fc9b986fdc9a588e7e769a261fe',
  // siem:dga_nxdomain_wave
  '75f1e13ccea9cf38b7d406b07378dacc9cd554934f46c813a067d3b58d4197f1',
  // siem:distributed_waf_idp_brute_force
  'd43f79ce119ffeaf04280dfed6c5e434b7e37766013b40d70bd62345813767a6',
  // siem:dns_tunneling_high_entropy_burst
  '6372c6dcb7ed71dae0cb243f5364a67d052058ec62193e428cbeb92874ce0139',
  // siem:egress_or_dns_ioc_hit
  'b6264f5fc778c450fdf233f9a566b7203421367db1b4b69add4ed1b798752f9f',
  // siem:imds_ssrf_followed_by_cloud_iam_abuse
  '9913c4559c2e0360e6fee00a2d4021ceb7d5deecc1120e580a8ad20b817cc3c2',
  // siem:k8s_bulk_secret_enumeration
  'eabf57714def7baa1e241e59430fb6b3075dd155c53d7106462acb79a2c9dddc',
  'ff6132b236d6034a2442c2f2039d39838aa1ad3a11810166e6cef6802fa0d1c2',
  // siem:k8s_cluster_admin_binding
  '77ba0bed78358a167e339b0ebc7a0712e22383a0c45a084087d43d2d5b33660e',
  // siem:k8s_exec_into_prod_pod
  '404e3873a79fd0381e9d07d25af0451657f4fa04aa3ee6619aaba921e6d5ada6',
  // siem:k8s_secret_list_denied_burst
  'ff04010e5f5ef2abce9e1b2eec33d7fbc2000decedffe1e8023af090bd3f8ba0',
  // siem:k8s_secret_list_read
  '87bd568e1dc55c311d6338eab0cd954317eaacbe2587bd0b1c0a368ed10ee4fb',
  // siem:mass_storage_object_exfiltration
  'c25312362b7156045511fa20b368f91cad9d8e8c3bab887647fdcdaf03d6b024',
  // siem:mcp_tool_burst_and_secret_access
  '4846733824f688d00fba57e0136f920f13140353af279ed6830e7a12c205f8b8',
  // siem:scm_branch_protection_disabled_then_push
  '6368fd10adb3baf4da5c277355ef201610a100ebdf7ecf4b58f353f1136ab53c',
  // siem:single_ip_credential_spray
  'a7a40486d95e754af83635a3bd518832bd9172f4cb1666911648ebc105ab7d98',
  // siem:ssh_or_syslog_auth_burst
  'b4ffd43d37e2c7037044c11e4d29ff9cfce3a8cbb82a5784b990e5722066e20f',
  // siem:waf_bypass_followed_by_edr_shell
  '4771bce421fbee933c100155ff26442afc8f03ba0dd290914131fd18ad61e61f',
  // siem:waf_probe_to_origin_5xx
  'ad6f439b53d0c96701be8a551c76474ea61a46ce15e69cb140eed48cf7819554',
  // siem:waf_sensitive_file_probe_wave
  '1773bee257e49d22b2c477d5fd13bab615106680b6742d81324174c654a1c926',
  // siem:waf_sqli_rce_block_spike
  '94c01eb210e4c2a4b05d16e248957550e4e5ba03aebe1822ee9ac4e9951679cf',
]);

export function shippedWithoutBase(ruleKey: string, version: object): boolean {
  return SHIPPED_WITHOUT_BASE.has(canonicalHash({ rule_key: ruleKey, ...version }));
}
