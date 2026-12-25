import validators from './generated/wire.cjs';
import type {components as DetailComponents} from './generated/c09';
import type {components as DiscoveryComponents} from './generated/c51';
export type InventoryDetail=DetailComponents['schemas']['InventoryDetail'];
import type { components } from './generated/c03';

export type Asset=components['schemas']['Asset'];
export type AssetPage=components['schemas']['AssetPage'];
export type Source=components['schemas']['Source'];
export type SourcePage=components['schemas']['SourcePage'];
export type SourceProfile={tenant_id:string;source_id:string;source_state:string;managed:boolean;config:{profile_revision:string;heartbeat_seconds:number;inventory_seconds:number;spool_limit_bytes:number};applied_revision:string|null;last_config_contact_at:string|null;last_contact_at:string|null;last_successful_inventory_at:string|null};
export type Session=components['schemas']['Session'];
export type FactEvidence12={observation_id:string;origin:{source_id:string;source_kind:'agent'|'collector'|'portable';generation_id:string};source_sequence:string;collected_at:string;clock_quality:string};
export type RecordPage12={section:string;projection_revision:string;section_state:{status:string;clock_uncertain:boolean;last_attempt:FactEvidence12;sources?:{source_id:string;status:string;collected_at:string}[]}|null;items:{record_key:string;field:string;value:unknown;evidence:FactEvidence12}[];next_cursor:string|null};
export type TopologyNode={id:string;kind:'host'|'subnet'|'gateway';label:string;detail?:string;asset_uid?:string;router?:boolean;device?:'server'|'workstation'|'virtual_machine'|'hypervisor'|'router'|'switch'|'unknown';site_id?:string};
export type DeviceType='server'|'workstation'|'virtual_machine'|'hypervisor'|'switch'|'router'|'firewall'|'access_point'|'printer'|'storage'|'cloud'|'other';
export type MapPoint={x:number;y:number};
export type LinkKind='copper'|'fiber'|'wireless'|'trunk'|'vpn'|'virtual'|'logical';
export type MapDocument={positions:Record<string,MapPoint>;devices:{id:string;type:DeviceType;label:string;note?:string;address?:string;at:MapPoint}[];links:{id:string;a:string;b:string;kind:LinkKind;port_a?:string;port_b?:string;label?:string}[];groups:{id:string;label:string;color:'green'|'blue'|'amber'|'red'|'gray'|'violet';at:MapPoint;width:number;height:number}[];notes:{id:string;text:string;at:MapPoint}[];overrides:Record<string,{type?:DeviceType;label?:string;hidden?:boolean;zone?:string;tier?:MapTier}>};
// макет 62: ярус узла на схеме L3, заданный вручную
export type MapTier='gateway'|'core'|'distribution'|'access';
export type NetworkMap={revision:string;updated_at:string|null;updated_by:string|null;document:MapDocument};
export type LinkLoad={ab_pct:number;ba_pct:number;ab_bps:number;ba_bps:number;pct:number;window_seconds:number;at:string};
export type TopologyLink={a:string;b:string;role?:'gateway';layer:'L2'|'L3';confidence:'confirmed'|'probable'|'weak';evidence:{source:string;detail:string;origin?:string}[];conflicts?:string[];port_a?:string;port_b?:string;speed_mbps?:number;lacp?:number;load?:LinkLoad;manual_link_id?:string};
// C58.10 (макет 24): узел без связей L2 и причина; коммутаторы с портами для «Связать»; ответ «Связать»
export type UnlinkedReason='no_l2'|'port_unknown'|'ping_only'|'routed'|'snmp_down'|'collector_offline';
export type TopologyUnlinked={node:string;label:string;ip:string;site_id:string;asset_uid?:string;reason:UnlinkedReason};
export type TopologySwitch={node:string;target_id:string;label:string;site_id:string;ports:{name:string;up:boolean;speed_mbps:number}[]};
export type L2Link={link_id:string;asset_uid?:string;ip?:string;target_id:string;port:string};
export type Conflict={conflict_id:string;reason_code:string;state:'open'|'resolved'|'dismissed';revision:string;source_record_key:string;source_id:string;namespace:string;source_local_id:string;resolution_state:string;asset_uid:string|null;candidate_asset_uids:string[];pending_observations:number;observed_hostname?:string;identifiers?:{kind:string;value:string}[];source_kind:string;site_id:string;site_name:string;observed_at:string|null;candidates:ConflictCandidate[]};
export type ConflictCandidate={asset_uid:string;name:string;ip:string;os:string;retired:boolean};
export type ConflictPage={tenant_id:string;state:string;items:Conflict[];next_cursor:string|null};
export type ConflictResult={conflict_id:string;action:string;asset_uid:string|null;replayed_observations:number};
export type SourceRecord={source_record_key:string;source_id:string;namespace:string;source_local_id:string;observations:number};
export type SourceRecordPage={tenant_id:string;asset_uid:string;version:string;items:SourceRecord[]};
export type AssetOperation={operation_id:string;kind:'merge'|'split';from_asset_uid:string;to_asset_uid:string;created:boolean;moved_records:number;relinked_observations:number;rebuilt_observations:number};
export type Evidence={observation_id:string;source_id:string;source_kind:'agent'|'collector'|'portable';collected_at:string;clock_quality:string};
export type AssetClassName='server'|'workstation'|'network_device'|'printer'|'virtual_machine'|'unknown';
export type CIEnd={kind:'asset'|'service';id:string};
export type Relation={relation_id:string;relation_type:'runs_on'|'uses'|'depends_on'|'hosts'|'connected_to';from:CIEnd;to:CIEnd;origin:'manual'|'observed';confidence:'confirmed'|'probable'|'weak';note:string|null;valid_from:string;valid_to:string|null;actor_ref:string};
export type RetiredAsset={asset_uid:string;display_name:string|null;observed_hostname:string|null;last_inventory_at:string|null;retired:{retired_at:string;reason:string;retired_by:string}};
export type AssetCMDB={tenant_id:string;asset_uid:string;class:{observed:AssetClassName;observed_reason:string;manual:AssetClassName|null;effective:AssetClassName};business_revision:string;software_count:number;component_count:number;relations:Relation[];retired:{retired_at:string;reason:string;retired_by:string}|null};
export type Installation={record_key:string;name:string|null;version:string|null;publisher:string|null;architecture:string|null;package_source:string|null;evidence:Evidence};
export type SoftwarePage={tenant_id:string;asset_uid:string;items:Installation[];next_cursor:string|null};
export type Component={section:'hardware'|'resources';record_key:string;kind:string|null;name:string|null;vendor:string|null;model:string|null;serial:string|null;size_bytes:string|null;evidence:Evidence};
export type ComponentList={tenant_id:string;asset_uid:string;items:Component[]};
export type Product={name:string;publisher:string|null;installations:number;assets:number;versions:string[];asset_uids:string[]};
export type ProductList={tenant_id:string;query:string;items:Product[]};
export type CIService={service_uid:string;name:string;description:string|null;criticality:'unknown'|'low'|'medium'|'high'|'critical';revision:string;created_at:string;retired_at:string|null};

// C54 — РСМ (contracts/c54-rsm.schema.json)
export type RSMColor='green'|'yellow'|'red'|'grey';
export type RSMReason={code:string;ref?:string;name?:string;count?:number;detail?:string};
export type RSMNodeState={node_kind:string;node_id:string;color:RSMColor;hosts:number;green:number;yellow:number;red:number;grey:number;unassigned:number;reasons:RSMReason[];computed_at:string;fresh:number;problems:Partial<Record<'stale'|'no_data'|'missing'|'baseline'|'conflict'|'alarm',number>>};
export type RSMDirection={direction_uid:string;name:string;revision:string;created_at:string;retired_at:string|null;state?:RSMNodeState|null};
// итоговый макет 57: сводка узла дерева «Состояния»
export type RSMSummaryKind='site'|'direction'|'system'|'environment'|'component';
export type RSMWorstHost={asset_uid:string;name:string;color:RSMColor;cpu:number|null;memory:number|null;disk:number|null;cpu_level:''|'warn'|'crit';memory_level:''|'warn'|'crit';disk_level:''|'warn'|'crit'};
export type RSMNodeSummary={kind:RSMSummaryKind;id:string;site:string;hosts:number;green:number;yellow:number;red:number;grey:number;fresh:number;stale:number;alarms:number;alarms_crit:number;baseline:number;conflicts:number;metrics:boolean;worst:RSMWorstHost[];computed_at:string|null};
export type RSMOverview={tenant_id:string;state:RSMNodeState|null;directions:RSMDirection[];proposals:number;counters:{systems:number;critical:number;with_problems:number;without_owner:number};unassigned:number};
// C57.04 — метки организации (справочник ведёт администратор)
export type LabelColor='magenta'|'blue'|'green'|'amber'|'violet'|'teal'|'grey';
export type LabelRef={label_id:string;name:string;color:LabelColor;kind:'user'|'platform'};
export type Label=LabelRef&{revision:string;created_at:string;retired_at:string|null;counts:{system:number;component:number;host:number}};
export type LabelObjectKind='system'|'component'|'host';
export type RSMSystemState={service_uid:string;name:string;criticality:CIService['criticality'];direction_uid:string|null;business_owner:string|null;state:RSMNodeState;labels:LabelRef[];platform:PlatformSummary|null};
export type RSMSystemPage={items:RSMSystemState[];offset:number;next_offset:number|null};
export type RSMSystem=CIService&{direction_uid:string|null;business_owner:string|null;it_subject_id:string|null;maintenance_window:string|null;on_call:string|null;backup_subject_id:string|null};
export type RSMEnvKind='prod'|'test'|'dev'|'stage'|'dr'|'other';
export type RSMEnvironment={environment_id:string;service_uid:string;kind:RSMEnvKind;name:string;revision:string};
export type RSMComponent={component_id:string;environment_id:string;name:string;critical:boolean;baseline:Record<string,unknown>;revision:string;role:string|null;min_hosts:number|null};
export type RSMSystemDetail={system:RSMSystem;state:RSMNodeState|null;environments:(RSMEnvironment&{state:RSMNodeState|null;components:(RSMComponent&{state:RSMNodeState|null;rules:RSMRule[]})[]})[]};
export type RSMRule={rule_id:string;component_id:string;kind:'subnet'|'hostname_glob'|'ad_ou'|'software'|'asset_class'|'label';pattern:string;mode:'propose'|'auto';enabled:boolean;revision:string;created_at:string;retired_at:string|null};
export type RSMBinding={binding_id:string;component_id:string;asset_uid:string;status:'active'|'proposed'|'rejected';is_primary:boolean;origin:'manual'|'import'|'rule';rule_id:string|null;valid_from:string;valid_to:string|null;actor_ref:string};
export type RSMHostRow={asset_uid:string;name:string;color:RSMColor;reasons:RSMReason[];last_inventory_at:string|null;binding_id:string;is_primary:boolean;origin:string};
export type RSMComponentDetail={component:RSMComponent;environment:RSMEnvironment;system_name:string;state:RSMNodeState|null;rules:RSMRule[];hosts:RSMHostRow[];offset:number;next_offset:number|null};
export type RSMBindingPath={binding:RSMBinding;component_name:string;critical:boolean;environment_name:string;environment_kind:RSMEnvKind;service_uid:string;system_name:string};
export type RSMProposal=RSMBindingPath&{asset_name:string};
export type RSMUnassignedPage={total:number;items:{asset_uid:string;name:string;ip?:string;os?:string|null;site?:string;since?:string;last_inventory_at?:string|null}[];next_cursor:string|null};
export type AssetRSM={asset_uid:string;state:{asset_uid:string;color:RSMColor;reasons:RSMReason[];last_inventory_at:string|null;computed_at:string}|null;bindings:RSMBindingPath[];labels:LabelRef[]};
export type RSMCompHost={asset_uid:string;name:string;ip:string;color:RSMColor;reasons:RSMReason[]};
export type RSMComposition={system:RSMSystem;state:RSMNodeState|null;sites:number;environments:{environment_id:string;name:string;kind:RSMEnvKind;state:RSMNodeState|null;components:{component_id:string;name:string;critical:boolean;state:RSMNodeState|null;hosts:RSMCompHost[];more:number}[]}[];depends_on:{service_uid:string;name:string}[];dependents:{service_uid:string;name:string}[]};
export type RSMProblems=RSMNodeState['problems'];
export type RSMChange={occurred_at:string;source:'cmdb'|'asset';object_type:string;action:string;detail:Record<string,unknown>;asset_uid:string|null;asset_name:string};
export type RSMSystemCard={system:RSMSystem;state:RSMNodeState|null;direction_name:string|null;it_subject_name:string|null;backup_subject_name:string|null;tickets_open:number;tickets_total:number;sites:number;site_names:string[];vms:number;alarms_open:number;open_incident:string|null;env_kinds:RSMEnvKind[];matrix:{name:string;critical:boolean;color:RSMColor;cells:Partial<Record<RSMEnvKind,{component_id:string;hosts:number}>>;problems:RSMProblems}[];attention:{color:RSMColor;code:string;detail:string;component_name:string;component_id:string;environment_name:string;hosts:{asset_uid:string;name:string}[];total:number}[];depends_on:RSMDependency[];dependents:RSMDependency[];changes:RSMChange[];changes_total:number;labels:LabelRef[];platform:PlatformSummary|null};
export type Impact='required'|'reserve'|'info';
export type RSMDependency={relation_id:string;component_id:string|null;component_name:string|null;impact:Impact;reserve_group:string|null;reserve_min:number|null;effect:''|'yellow'|'red';service_uid:string;name:string;criticality:CIService['criticality'];color:RSMColor;problems:RSMProblems};
export type RSMComponentHost=RSMHostRow&{ip:string;site:string;values:Record<string,string>};
export type RSMComponentCard=Omit<RSMComponentDetail,'hosts'>&{hosts:RSMComponentHost[];service_uid:string;it_subject_name:string|null;sites:{name:string;count:number}[];networks:{name:string;count:number}[];baseline_summary:{key:string;label:string;expected:string;values:{name:string;count:number}[];deviations:number;no_data:number}[];matched:number;tickets_open:number;tickets_total:number;labels:LabelRef[];placement:PlacementGroup[];placement_hosts:number};
export type RSMNav={systems:number;components:number;hosts:number;conflicts:number;my_tasks:number;tickets_open:number;alarms_open:number;sites:number;discovery_new:number};
export type RSMComponentRow={component_id:string;name:string;role:string|null;critical:boolean;service_uid:string;system_name:string;environment_name:string;environment_kind:RSMEnvKind;state:RSMNodeState|null;baseline:{os?:string;software?:Record<string,string>}};
export type SourceOverview={source_id:string;hosts:number;targets:{ssh:number;winrm:number;snmp:number;errors:number;disabled:number};last_error:string|null;last_error_target:string|null;last_collected_at:string|null;collected_by:{collector_id:string;kind:'ssh'|'winrm'|'snmp';address:string}|null;problems:{section:string;reason_code:string;hosts:number}[]};
export type RSMCollectResult={hosts:number;requested:number;recent:number;agents:number;no_target:number;auto_targets?:number;auto_missing?:string[]};
export type RSMSoftwarePage={hosts:number;products:{name:string;hosts:number;versions:{version:string;hosts:number}[]}[];truncated:boolean};
export type RSMTicketList={items:{ticket_id:string;number:string;kind:TicketKind;title:string;state:string;priority:number;created_at:string;open:boolean}[];open:number};
export type HostOverview={asset_uid:string;name:string;state:{asset_uid:string;color:RSMColor;reasons:RSMReason[];last_inventory_at:string|null;computed_at:string}|null;bindings:RSMBindingPath[];os:string|null;ip:string;mac:string;domain:string;site:string;hardware:string;sections:{name:string;source_id:string|null;source_kind:'agent'|'collector'|'portable'|null;acquisition:string|null;collected_at:string|null;status:string}[];presence:{state:'present'|'missing';network_name:string;ip:string;ports:number[];last_seen:string}[];targets:{target_id:string;kind:'ssh'|'winrm'|'snmp';address:string;state:string;last_collected_at:string|null;last_error:string|null}[];software_count:number;tickets_open:number;tickets_total:number;labels:LabelRef[];placement:HostPlacementInfo;digest:HostDigest};
// итоговый макет 08: сводка обзора хоста
export type HostDigest={software_top:{name:string;version:string}[];users:{admins:string[];rdp:string[];users:string[];local:string[];last_logon:{name:string;at:string}|null};interfaces:{name:string;addresses:string[];mac:string;gateways:string[];dns:string[]}[];open_ports:number[];cpus:number;memory_mb:number;rack:string};
export type RSMSystemQuery={fields?:string;color?:string;criticality?:string[];env?:string;direction?:string;problems?:boolean;no_owner?:boolean;label?:string;q?:string;offset?:number;limit?:number};
export type RSMImportResult={dry_run:boolean;format:string;counts:Record<string,number>;rows:{line:number;system:string;environment:string;component:string;host:string;status:string;asset_uids:string[];creates:string[];detail?:string}[]};
export type ServicePage={tenant_id:string;items:CIService[];next_cursor:string|null};
export type ServiceDetail=CIService&{tenant_id:string;relations:Relation[]};
export type RoleName='accountable'|'business_owner'|'technical'|'custodian';
export type Subject={subject_id:string;kind:'person'|'team';name:string;contact:string;active:boolean;username:string|null;revision:string;site_fallback:boolean;members:number;origin:'local'|'ldap';synced_at:string|null;directory_login?:string;login:SubjectLogin|null};
export type LoginRole='admin'|'operator'|'viewer'|'requester';
export type SubjectLogin={role:LoginRole;enabled:boolean;auth_source:'local'|'directory';last_login_at:string|null;password_change_required:boolean};
export type LoginInfo=SubjectLogin&{user_id:string;username:string;sessions:number;revision:string};
export type DirectoryPerson={external_id:string;name:string;login:string;mail:string;ou:string;state:'added'|'not_added'|'disabled';subject_id:string|null;has_login:boolean};
export type SourceLink='online'|'silent'|'off'|'upload'|'pending';
export type SourceScreenRow={source_id:string;source_kind:'agent'|'collector'|'portable';name:string;site_id:string;site_name:string;state:'pending'|'active'|'revoked'|'disabled';link:SourceLink;last_contact_at:string|null;last_collect_at:string|null;targets:number;hosts:number;version:string|null};
export type SourceScreenPage={totals:{all:number;collectors:number;collectors_silent:number;agents:number;agents_silent:number;portable:number;disabled:number};total:number;items:SourceScreenRow[]};
export type CredentialStat={credential_id:string;targets:number;failing:number;last_ok_at:string|null;secret_form:string|null};
export type TargetLabel={target_id:string;host:string|null;credential_name:string;collector_name:string};
export type SourceSummary=SourceScreenRow&{segments:string[];sole_hosts:number;target_errors:number};
export type DirectoryPeoplePage={mode:'all'|'selected'|null;totals:{all:number;added:number;not_added:number;disabled:number};ous:string[];total:number;items:DirectoryPerson[]};
export type DirectoryPeopleAdded={added:number;logins:number;problems:string[]};
export type CenterAdmin={user_id:string;username:string;name:string|null;subject_id:string|null;auth_source:'local'|'directory';enabled:boolean;password_change_required:boolean;password_changed_at:string|null;last_login_at:string|null;created_at:string|null;disabled_at:string|null;sessions:number;bootstrap:boolean;revision:string;admin:boolean};
export type CenterAdminResult={admin:CenterAdmin|null;one_time_password:string|null;sessions_ended:number};
export type SubjectLoginDetail={subject_id:string;login:LoginInfo|null;one_time_password:string|null;sessions_ended:number};
export type OrgOverview={tenant_id:string;members:Record<string,string[]>;assets:Record<string,number>;systems:Record<string,number>};
export type RegistryHost={asset_uid:string;name:string;ip:string;os:string;os_family:'windows'|'linux'|'macos'|'network'|'other'|'unknown';asset_class:string;site_id:string;site_name:string;segment:string;accountable_id:string|null;accountable_name:string;team_name:string;site_fallback:boolean;system_uid:string|null;system_name:string;component_name:string;sections_ok:number;sections_total:number;sources:string[];freshness:'fresh'|'stale'|'unknown';last_inventory_at:string|null;created_at:string;computed_at:string;labels:LabelRef[];platforms:PlatformRef[];main_user_state?:'none'|'auto'|'manual'|'unmatched';main_user_id?:string|null;main_user_name?:string;main_user_department?:string;main_user_account?:string;monitor?:HostMonitor;os_support?:'ended'|'soon'|'ok'|'unknown'};
export type HostMonitor={alarm:{metric:AlarmMetric;label:string;severity:'warn'|'crit';value:number;opened_at:string}|null;window:{kind:'maintenance'|'silence';until:string}|null};
// C58.12 (макет 31): основной пользователь хоста и входы за 30 дней
export type HostMainUser={asset_uid:string;state:'none'|'auto'|'manual'|'unmatched';subject_id:string|null;name:string;department:string;account:string;pinned_at:string|null;logons:{account:string;sid?:string;days:number;last:string}[];window_days:30};
export type HostCounters={total:number;fresh:number;partial:number;stale:number;unknown:number;without_owner:number;new_7d:number;computed_at:string|null};
export type HostRegistryPage={items:RegistryHost[];total:number;offset:number;limit:100|250|500;counters:HostCounters};
export type PlatformKind='kvm'|'vsphere'|'ovirt'|'redfish'|'ad'|'hyperv'|'proxmox'|'kubernetes'|CloudProvider;
export type PlatformObjectView={instance_id:string;platform:PlatformKind;instance_name:string;ref:string;kind:'datacenter'|'cluster'|'host'|'vm'|'datastore'|'network'|'pool'|'chassis'|'bmc'|'computer';name:string;asset_uid:string|null;attrs:Record<string,string|number|boolean|null>;first_seen:string;last_seen:string;removed_at:string|null};
// C58.13 (макет 37): сводка кластера Kubernetes
export type K8sNamespace={name:string;system_uid:string|null;system_name:string;system_label:string;environment:string;owner:string;state:'ok'|'not_ready'|'restarts'|'no_owner';restarts:number;not_ready:number;pods:number;workloads:number;images:string[];image_count:number;nodes:{node:string;pods:number}[];created:string};
export type K8sView={instance_id:string;name:string;version:string;system_uid:string|null;criticality:'unknown'|'low'|'medium'|'high'|'critical';last_snapshot_at:string|null;complete:boolean;errors:string[];node_count:number;nodes_in_registry:number;namespace_count:number;pod_count:number;image_count:number;namespaces:K8sNamespace[];nodes:{name:string;asset_uid:string|null;ready:boolean;roles:string;kubelet:string;os_image:string;ip:string;pods:number}[];images:{image:string;pods:number;namespaces:string[]}[];history:{kind:'host'|'namespace'|'image';name:string;change:'added'|'removed';at:string}[]};
export type PlatformSummary={instance_id:string;platform:PlatformKind;instance_name:string;last_snapshot_at:string|null;complete:boolean;hosts:number;vms:number;computers:number;unmatched:number;removed:number;errors:string[]};
export type HostPlacement={asset_uid:string;platform:PlatformKind;instance_name:string;hypervisor:string;hypervisor_asset_uid:string|null;cluster:string|null};
export type PlacementGroup={hypervisor:string;hypervisor_asset_uid:string|null;cluster:string|null;platform:PlatformKind;hosts:string[]};
export type HypervisorVM={name:string;state:string;vcpu:number|null;memory_mb:number|null;asset_uid:string|null;template:boolean;service_uid:string|null;system_name:string|null;component_id:string|null;component_name:string|null};
export type PlacementRisk={component_id:string;component_name:string;service_uid:string;system_name:string;hosts_here:number;hosts_total:number};
export type PlatformRef={service_uid:string;name:string;platform:string};
export type HostPlacementInfo={vm:HostPlacement|null;vms:HypervisorVM[];vms_total:number;risks:PlacementRisk[];systems:PlatformRef[];hypervisor:HypervisorRole|null};
export type HypervisorRole={instance_id:string;platform:PlatformKind;instance_name:string;service_uid:string|null;system_name:string|null;snapshot_at:string|null;version:string;cluster:string;cluster_hosts:number;datacenter:string;hardware:string;cpu_cores:number|null;memory_mb:number|null;datastores:{name:string;capacity_gb:number;free_gb:number}[]};
// итоговый макет 04: состав платформы и «Взять в учёт» ВМ
export type PlatformHostRow={ref:string;name:string;asset_uid:string|null;maintenance:boolean;vms:number;unmatched:number};
export type PlatformComposition={instance_id:string;product:string;clusters:{name:string;datacenter:string;vms:number;hosts:PlatformHostRow[]}[];unmatched:{ref:string;name:string;ip:string;host:string}[];unmatched_total:number;by_system:{service_uid:string;name:string;vms:number}[]};
export type PlatformTakeResult={items:{ref:string;name:string;ip:string;result:'done'|'skipped'|'failed';code:string;asset_uid:string|null}[];done:number};
export type PlatformInstance={instance_id:string;platform:PlatformKind;instance:string;name:string;last_snapshot_at:string|null;last_complete_at:string|null;objects:Record<string,number>;matched:number;unmatched:number;removed:number;errors:string[]};
export type MetricRange='1h'|'24h'|'7d'|'30d'|'13mo';
export type MetricSeries={metric:'cpu_pct'|'memory_pct'|'disk_used_pct'|'net_in_bps'|'net_out_bps'|'uptime_seconds';stat:'min'|'avg'|'max'|'value';label:string;points:[number,number|null][]};
export type HostMetrics={asset_uid:string;configured:boolean;range:MetricRange;step_seconds:number;last_point_at:string|null;memory_total_mb:number|null;series:MetricSeries[];services:{name:string;running:boolean}[];limits:{metric:AlarmMetric;warn_value:number|null;crit_value:number|null}[];availability:{last_at:string;reachable:boolean;pct_24h:number|null}|null};
// Свои отчёты (contracts/reports.schema.json)
export type ReportBlock={kind:'heading'|'text'|'number'|'table'|'metrics'|'map'|'signatures';title:string;text?:string;dataset?:string;columns?:string[];filters?:Record<string,string[]>;query?:string;sort?:string;desc?:boolean;group?:string;site?:string;signers?:[string,string][]};
export type ReportTemplate={template_id:string;name:string;blocks:ReportBlock[];form_name:string|null;form_marks:string[];revision:string;updated_at:string};
export type ReportFileBlock={kind:'heading'|'text'|'table'|'map'|'signatures';title?:string;text?:string;columns?:string[];rows?:string[][];image?:string};
export type AlarmMetric='cpu_pct'|'memory_pct'|'disk_used_pct'|'service_down'|'unreachable';
export type TicketRef={ticket_id:string;number:string;state:string};
export type Alarm={alarm_id:string;asset_uid:string;host_name:string;site_name:string;metric:AlarmMetric;label:string;severity:'warn'|'crit';state:'open'|'closed';opened_at:string;closed_at:string|null;last_value:number;rule:string;acknowledged_by:string|null;acknowledged_at:string|null;silenced_until:string|null;suppressed_by:TicketRef|null;incident:TicketRef|null;window:{window_id:string;kind:'maintenance'|'silence'}|null;revision:string;systems:{system_uid:string;system_name:string;criticality:string;component_id:string;component_name:string}[]};
export type AlarmCounters={open:number;crit:number;warn:number;with_incident:number;suppressed:number;closed_24h:number};
export type AlarmPage={items:Alarm[];total:number;counters:AlarmCounters};
export type AlarmEvent={at:string;kind:string;actor:string;detail:string};
export type AlarmDetail={alarm:Alarm;events:AlarmEvent[]};
export type AlarmQuery={state?:'open'|'closed'|'all';severity?:''|'warn'|'crit';asset?:string;system?:string;criticality?:''|'medium'|'high'|'critical';view?:''|'incident'|'suppressed'|'acknowledged';offset?:number;limit?:number};
export type Threshold={rule_id:string|null;metric:AlarmMetric;scope_kind:'default'|WindowObject['kind'];scope_id:string|null;scope_name:string|null;warn_value:number|null;warn_minutes:number;crit_value:number|null;crit_minutes:number;built_in:boolean;revision:string|null};
export type WindowObject={kind:'site'|'rack'|'system'|'environment'|'component'|'label'|'host';id:string;name:string};
export type MonitoringWindow={window_id:string|null;kind:'maintenance'|'silence';objects:WindowObject[];starts_at:string;ends_at:string;repeat:'once'|'daily'|'weekly';state:'active'|'planned'|'ended';author:string;suppressed_7d:number;revision:string|null};
export type MonitoringSilentAgent={asset_uid:string;name:string;site_name:string|null;last_metric_at:string|null;last_contact_at:string|null;contact:boolean};
export type MonitoringTargetKind='ssh'|'winrm'|'snmp'|'vsphere'|'ovirt'|'proxmox'|'redfish'|'kubernetes';
export type MonitoringOverview={generated_at:string;metrics_configured:boolean;metrics_host:string|null;storage:{size_bytes:number|null;retention:string|null}|null;monitored:number;open_alarms:number;
 agents:{total:number;silent:number|null;contact:number;no_contact:number;items:MonitoringSilentAgent[]};
 probe:{enabled:boolean;min_criticality:'any'|'low'|'medium'|'high'|'critical';objects:number|null;unreachable:number};
 targets:{kind:MonitoringTargetKind;total:number;errors:number;auth_errors:number}[]};
export type MonitoringWindowList={items:MonitoringWindow[];active:number;planned:number;suppressed_7d:number};
export type MonitoringSettings={probe_enabled:boolean;probe_min_criticality:'any'|'low'|'medium'|'high'|'critical';revision:string|null};
export type IncidentRule={rule_id:string;name:string;enabled:boolean;severity:'warn'|'crit';metrics:AlarmMetric[];min_criticality:'any'|'low'|'medium'|'high'|'critical';objects:WindowObject[];hold_minutes:number;impact:number;urgency:number;merge_minutes:number;during_maintenance:boolean;on_close:'none'|'comment'|'resolve';assignee:'none'|'system'|'subject';subject_id:string|null;subject_name:string|null;incidents_30d:number;revision:string|null};
export type InfraKind='room'|'rack'|'chassis'|'storage'|'ups'|'switch'|'pdu'|'other';
export type InfraObject={object_id:string;kind:InfraKind;name:string;site_id:string;parent_id:string|null;height_u:number|null;model:string;note:string;origin:'manual'|'csv';revision:string;retired_at:string|null};
export type InfraNode={depth:number;kind:InfraKind|'host'|'cluster'|'platform';object_id:string|null;asset_uid:string|null;name:string;detail:string;units:string;color:RSMColor;reason:RSMReason|null;via:string;counts:Record<string,number>};
export type InfraTree={sites:{site_id:string;name:string}[];items:InfraNode[];counters:Record<RSMColor,number>};
export type InfraUnit={placement_id:string;item_kind:'host'|'object'|'rack';item_id:string;name:string;model:string;kind:string;unit_from:number;unit_to:number;color:RSMColor;asset_uid:string|null};
export type InfraCard={object:InfraObject;site_name:string;room_name:string|null;color:RSMColor;units:InfraUnit[];used_u:number;racks:InfraNode[];placed_in:InfraUnit|null;impact:{physical_hosts:number;vms:number;hosts_total:number;systems:{system_uid:string;system_name:string;criticality:string;component_id:string;component_name:string}[]};alarms:Alarm[]};
export type InfraImportResult={rows:number;created_objects:number;placed:number;errors:{line:number;code:string;detail:string}[]};
export type AssetPlatform={asset_uid:string;items:{object:PlatformObjectView;links:{type:string;direction:'out'|'in';object:PlatformObjectView}[]}[]};
export type HostTreeNode={key:string;label:string;count:number;children:HostTreeNode[]};
export type HostTree={by:'site'|'owner'|'system'|'os';nodes:HostTreeNode[]};
export type HostBulkResult={hosts:number;applied:number;unchanged:number;requested:number;agents:number;no_target:number};
export type CoverageFlag='yes'|'no'|'na';
export type HostCoverage={total:number;items:{asset_uid:string;name:string;system:string;agent:CoverageFlag;collector:CoverageFlag;ad:CoverageFlag;platform:CoverageFlag;antivirus:CoverageFlag;monitoring:CoverageFlag;gaps:number}[];totals:Record<string,{yes:number;no:number}>;gaps:Record<string,number>};
export type HostSupport={total:number;items:{asset_uid:string;name:string;os:string;support_ends:string|null;state:'ended'|'soon'|'ok'|'unknown';hardware:string;system:string;ip:string}[];counters:Record<string,number>};
export type HostProfileRows={asset_uid:string;section:string;rows:{key:string;fields:Record<string,unknown>}[];truncated:boolean};
export type HostCompare={asset_uid:string;from:string;items:{kind:'added'|'changed'|'removed';section:string;record:string;label:string;field:string;before:unknown;after:unknown;at:string;source_id:string}[];sources:Record<string,string>;counters:Record<string,number>};
export type AssetFieldKind='text'|'list'|'person'|'date';
export type FieldObject='host'|'system';
export type AssetFieldInput={name:string;kind:AssetFieldKind;unique:boolean;options:string[];objects:FieldObject[];in_filters:boolean;required:boolean};
export type AssetField=AssetFieldInput&{field_id:string;revision:string;filled:number};
export type ObjectFieldValues={object_kind:FieldObject;object_id:string;fields:(AssetField&{value:string;value_name:string})[]};
export type HostQuery={fields?:string;q?:string;label?:string;site?:string;segment?:string;class?:string;os_family?:string;os?:string;owner?:string;team?:string;system?:string;component?:string;freshness?:string;alarm?:string;asset?:string;sort?:string;dir?:'asc'|'desc';offset?:number;limit?:number};
export type SubjectPage={tenant_id:string;items:Subject[];next_cursor:string|null};
export type SubjectResult={subject:Subject;reassigned_assignments:number};
export type Assignment={role:RoleName;subject_id:string;subject_name:string;subject_kind:'person'|'team';valid_from:string;valid_to:string|null;reason_code:string;note:string|null;actor_ref:string};
export type AssetAssignments={tenant_id:string;asset_uid:string;version:string;active:Assignment[];history:Assignment[]};
export type BulkAssignResult={applied:number;unchanged:number;stale_asset_uids:string[]};
export type WorklistItem={asset_uid:string;version:string;display_name:string|null;observed_hostname:string|null;assignments:Assignment[]};
export type WorklistPage={tenant_id:string;scope:'mine'|'team'|'unassigned'|'attention';items:WorklistItem[];next_cursor:string|null};
export type SearchItem={asset_uid:string;display_name:string|null;observed_hostname:string|null;observed_os:string|null;score:number|null;fragment:string;highlights:[number,number][]};
export type SearchPage={tenant_id:string;query:string;mode:'fulltext'|'fallback_exact';notice?:string;pending_index_events:number;items:SearchItem[];facets:{os:Record<string,number>;class:Record<string,number>};next_cursor:string|null};
export type Topology={tenant_id:string;generated_at:string;nodes:TopologyNode[];links:TopologyLink[];truncated:boolean;hosts_with_network_facts:number;unlinked?:TopologyUnlinked[];unlinked_truncated?:boolean;switches?:TopologySwitch[]};
export type SyncCounters={people_seen?:number;teams_seen?:number;created?:number;updated?:number;deactivated?:number;reactivated?:number;members_added?:number;members_removed?:number;logins_linked?:number;assignments_reassigned?:number;problems?:string[]};
export type SyncRun={run_id:string;mode:'full'|'incremental';started_at:string;finished_at:string;status:'succeeded'|'failed';counters:SyncCounters;error:string|null};
export type DirectorySyncStatus={tenant_id:string;configured:boolean;source:string|null;interval_minutes:number;full_sync_hours:number;teams_enabled:boolean;runs:SyncRun[]};
export type CSVRowResult={line:number;asset_uid:string;status:'applied'|'unchanged'|'stale_revision'|'not_found'|'invalid';field:string|null;business_revision:string|null};
export type CSVImportResult={tenant_id:string;dry_run:boolean;format:string;counts:Record<CSVRowResult['status'],number>;results:CSVRowResult[]};
export type WebhookEventType='asset.created.v1'|'asset.facts_changed.v1'|'responsibility.assigned.v1'|'observation.recorded.v1'|'source.contact_updated.v1'|'source.profile_updated.v1'|'ticket.created.v1'|'ticket.state_changed.v1'|'ticket.assigned.v1'|'ticket.sla_warning.v1'|'ticket.sla_breached.v1';
export type WebhookSubscription={subscription_id:string;url:string;event_types:WebhookEventType[];active:boolean;revision:string;created_at:string;pending:number;delivered:number;dead:number};
export type WebhookList={tenant_id:string;enabled:boolean;can_enable:boolean;event_types:WebhookEventType[];items:WebhookSubscription[]};
export type WebhookCreated={subscription:WebhookSubscription;signing_secret:string};
export type WebhookDelivery={event_id:string;event_type:WebhookEventType;occurred_at:string;state:'pending'|'delivered'|'dead';attempts:number;next_attempt_at:string|null;last_status:number|null;last_error:string|null;delivered_at:string|null};
export type WebhookDeliveryPage={tenant_id:string;subscription_id:string;items:WebhookDelivery[]};
// S3 — письма (макеты 74–75)
export type Criticality='critical'|'high'|'medium'|'low'|'unknown';
export type AnnouncementKind='outage'|'work'|'info';
export type PortalAnnouncement={kind:AnnouncementKind;title:string;text:string;starts_at:string;ends_at:string|null;updated_at:string|null};
export type AnnouncementInput={kind:AnnouncementKind;title:string;text:string;systems:string[];alarm_id:string|null;starts_at:string;ends_at:string|null;on_portal:boolean;on_state:boolean;by_mail:boolean;revision:string};
export type Announcement=PortalAnnouncement&Omit<AnnouncementInput,'systems'>&{announcement_id:string;systems:{service_uid:string;name:string}[]};
export type AnnouncementList={items:Announcement[];mail_ready:boolean};
export type MailEvent='alarm_crit'|'alarm_warn'|'alarm_closed'|'certificate'|'source_lost'|'announcement';
export type MailSettings={host:string;port:number;security:'starttls'|'tls'|'none';from:string;username:string;ca_name:string;ca_pem:string;base_url:string};
export type MailServer={secrets_available:boolean;revision:string|null;settings:MailSettings;password_set:boolean;ca_not_after:string|null;last_ok_at:string|null;last_error:string|null};
export type MailServerUpdate={revision:string;settings:MailSettings;password?:string};
export type MailRecipient={kind:'subject'|'owner'|'all'|'address';id?:string;name?:string};
export type MailRule={rule_id:string;events:MailEvent[];criticality:Criticality[];sites:string[];frequency:'now'|'daily'|'weekly';recipients:MailRecipient[];active:boolean;revision:string};
export type MailRuleRow=MailRule&{sent_today:number;last_sent_at:string|null};
export type MailLetterRow={letter_id:string;at:string;subject:string;recipient:string;state:'pending'|'sent'|'failed';error:string|null};
export type MailView={tenant_id:string;server:MailServer;rules:MailRuleRow[];letters:MailLetterRow[]};
export type MailLine={label:string;text:string;url:string;extra:string};
export type MailPreview={letter:{subject:string;at:string;lines:MailLine[];action:MailLine|null}|null};
export type SSOPeriod={not_before:string;not_after:string};
export type SSOSettings={title:string;metadata_url:string;entity_id:string;sso_url:string;certificates:string[];response_field:'upn'|'email'|'nameid';employee_field:'login'|'email';no_role:'deny'|'portal';deny_ad_password:boolean};
export type SSOView={tenant_id:string;revision:string|null;enabled:boolean;settings:SSOSettings|null;periods:SSOPeriod[];sp_entity_id:string;sp_acs_url:string;logins:{at:string;name:string;result:'ok'|'test'|'not_found'|'no_role'|'directory'|'failed'}[]};
export type SSOServer={entity_id:string;sso_url:string;certificates:string[];periods:SSOPeriod[]};
export type LoginMethods={sso:string|null;ad_password:boolean};
export type RuleAction='owner'|'label'|'ticket';
export type HostViewInput={name:string;filter:Record<string,string>;labels:Record<string,string>};
export type HostViewRuleInput={condition:Record<string,string>;labels:Record<string,string>;action:RuleAction;subject_id:string|null;label_id:string|null;priority:number|null;once_7d:boolean;enabled:boolean};
export type HostViewRule=HostViewRuleInput&{rule_id:string;subject_name:string|null;label_name:string|null;revision:string;hosts:number;last_run_at:string|null;last_error:string|null};
export type HostView=HostViewInput&{view_id:string;revision:string;rules:HostViewRule[];recipients:number};
export type ViewSubscription={frequency:'now'|'daily'|'weekly';recipients:MailRecipient[]|null;channels:{channel_id?:string;name:string;url?:string}[];revision:string};
export type ViewSubscriptionCard={subscription:ViewSubscription|null;channels:{channel_id:string;name:string}[];letters:{at:string;hosts:number;state:'sent'|'pending'|'failed';error:string|null}[];secrets_available:boolean};
export type MailTestResult={ok:boolean;recipient:string;error:string|null};
export type DirectoryWebSettings={url:string;base_dn:string;bind_dn:string;user_filter?:string;group_filter?:string;guid_attribute?:string;login_attribute?:string;changed_attribute?:string;interval_minutes?:number;full_sync_hours?:number;ca_certificate_pem?:string;tls_server_name?:string;people?:'all'|'selected'};
export type DirectorySettingsView={tenant_id:string;source:'none'|'web'|'config';secrets_available:boolean;revision:string|null;settings:DirectoryWebSettings|null;password_set:boolean};
export type DirectoryTestResult={ok:boolean;people_found:number;teams_found:number;error:string|null};
export type InstallerFile={name:string;component:'agent'|'collector'|'portable';os:'linux'|'windows';arch:string;format:'deb'|'rpm'|'tar.gz'|'msi'|'zip'|'exe'|'bin';bytes:number;sha256:string};
export type InstallerList={available:boolean;reason?:'RELEASE_NOT_INSTALLED'|'RELEASE_VERIFICATION_FAILED'|'NO_INSTALLERS_IN_RELEASE';release_version?:string;manifest_sha256?:string;signature_verified:boolean;files:InstallerFile[]};
export type RegistrationCode={code_id:string;source_kind:'agent'|'collector';site_id:string;collector_id:string|null;inventory_platform:'windows/amd64'|'linux/amd64'|null;max_uses:number;used:number;expires_at:string;revoked_at:string|null;comment:string;created_by:string;created_at:string;state:'active'|'exhausted'|'expired'|'revoked';code?:string;center_fingerprint?:string};
export type PortableScope={site_id:string;site_name:string;scope_id:string;namespace:string};
export type PortableReport={source_id:string;records:{observation_id:string;disposition:string;asset_id?:string;reason_code?:string}[];complete:boolean;remaining:number;encrypted:boolean;discovery?:{hosts:number;collected:number;no_access:number;no_profile:number;unreachable:number;skipped:number}};
export type PortableDiscoveryHost={ip:string;kind:string;ports:number[];outcome:string;reason:string|null;profile:string|null;observation_id:string|null;asset_uid:string|null;seen_at:string};
export type PortableEncryption={key_id:string;public_key:string};
export class ApiError extends Error {
 constructor(public status:number,public code:string,public requestId?:string){super(code)}
}
const messages:Record<string,string>={VIEW_LIMIT:'Представлений с правилами и подписками уже 200 — больше завести нельзя.',VIEW_NAME_TAKEN:'Представление с таким названием уже есть.',VIEW_RULE_LIMIT:'У представления уже 20 правил — больше завести нельзя.',VIEW_TOO_BIG:'В представлении больше 200 000 хостов: сузьте фильтр.',CHANNEL_NAME_TAKEN:'Канал с таким названием уже есть — выберите его из списка.',FIELD_LIMIT:'Полей уже 100 — больше завести нельзя.',FIELD_NAME_TAKEN:'Поле с таким названием уже есть.',FIELD_HAS_VALUES:'Поле заполнено: сменить тип или убрать объект нельзя, пока есть значения.',FIELD_VALUE_IN_USE:'Значение списка стоит на объектах — сначала замените его там.',FIELD_NOT_UNIQUE:'У поля есть повторяющиеся значения — уникальным его сделать нельзя.',FIELD_VALUE_TAKEN:'Такое значение уникального поля уже стоит на другом объекте.',FIELDS_REQUIRED:'Заполните обязательные поля актива.',FIELD_UNIQUE_ONE_HOST:'Обязательное поле уникальное — берите хосты в учёт по одному.',LICENSE_FORMAT:'Это не файл лицензии ТАКТ.',LICENSE_SIGNATURE:'Подпись лицензии не подтверждена: файл изменён или выдан не поставщиком.',LICENSE_TENANT:'Лицензия выдана для другой установки: сверьте ID установки.',LICENSE_VERSION:'Лицензия не распространяется на эту версию центра.',LICENSE_READ_ONLY:'Срок лицензии истёк: центр в режиме «только чтение». Загрузите новую лицензию.',MODULE_NOT_LICENSED:'Модуль не входит в лицензию.',LICENSE_LIMIT_REACHED:'Достигнут лимит лицензии.',SSO_METADATA_UNAVAILABLE:'По этому адресу метаданные получить не удалось: проверьте адрес, доступ с центра и сертификат сервера.',SSO_METADATA_INVALID:'Это не метаданные сервера входа SAML 2.0.',REPORT_FORM_INVALID:'Файл не похож на документ Word (.docx).',REPORT_INVALID:'Отчёт собрать не удалось: в нём нет данных для этого файла или слишком много строк.',REPORT_TOO_LARGE:'Отчёт или форма слишком большие: сузьте фильтры или уменьшите файл.',CREDENTIAL_NOT_ALLOWED:'Эта учётка не подходит: часть адресов вне сегментов её области, другой способ подключения или учётка отключена.',COLLECT_TOO_SOON:'Сбор этой цели уже запрошен: повторить можно через 2 минуты.',SCAN_SITE_AMBIGUOUS:'Этот адрес есть на нескольких площадках — выберите коллектор нужной площадки.',OUTSIDE_SEGMENTS:'Сканировать можно только адреса внутри заведённых сегментов площадки.',SCAN_TOO_WIDE:'Слишком широкий диапазон: не больше /22 за раз.',INVALID_INPUT:'Проверьте введённые данные.',ASSET_MERGED:'Карточка уже объединена с другой: откройте актуальную.',INVALID_OPERATION:'Операция недоступна: проверьте выбранные записи и UID.',CONFLICT:'Состояние изменилось: обновите список.',INVALID_RESOLUTION:'Это действие недоступно для выбранного конфликта.',AUTHENTICATION_REQUIRED:'Сессия завершилась. Войдите снова.',INVALID_CREDENTIALS:'Не удалось войти. Проверьте имя и пароль.',FORBIDDEN:'Недостаточно прав для этого действия.',NOT_FOUND:'Объект не найден или недоступен.',REVISION_MISMATCH:'Карточка изменилась. Обновите данные.',RATE_LIMITED:'Слишком много запросов. Повторите немного позже.',CONTRACT_MISMATCH:'Версии интерфейса и API несовместимы. Обратитесь к администратору.',INVALID_RESPONSE:'Сервер вернул ответ неизвестного формата.',RESPONSE_TOO_LARGE:'Ответ сервера слишком большой для показа: сузьте выборку.',NETWORK_ERROR:'Нет связи с сервером. Проверьте соединение.',CAPABILITY_NOT_ENABLED:'Эта возможность пока недоступна.',UNIT_RESERVED:'Экземпляр зарезервирован за другим сотрудником: выдать можно только ему или после отмены резерва.',INCOMPATIBLE_COMPONENT:'Комплектующее не подходит к модели актива по каталогу.',NO_PERSON_SUBJECT:'У вашей учётной записи нет записи в оргструктуре: «взять себе» недоступно, назначьте исполнителя вручную.',LOCATION_UNDER_INVENTORY:'По этому месту идёт инвентаризация: операции недоступны до её закрытия.',WINDOW_CONFLICT:'Окно пересекается с другими изменениями на тех же активах/сервисах: подтвердите планирование явно.',NO_CHANGE_WINDOW:'Сначала задайте окно обслуживания: начало, конец, риск, план работ и отката.',REGISTRATION_CODE_REJECTED:'Код не принят: неверный, просрочен, отозван или исчерпан.',ALREADY_REGISTERED:'Эта машина уже зарегистрирована этим кодом.',TARGET_EXISTS:'На этом узле уже есть активная цель сбора этого вида: отключите её или измените её параметры.',METRICS_UNAVAILABLE:'Хранилище метрик временно недоступно.',NOT_APPROVER:'Решение по заявке принимает только назначенный согласующий (или администратор).',PASSWORD_CHANGE_REQUIRED:'Вы вошли разовым паролем: задайте свой.',CURRENT_PASSWORD_INVALID:'Текущий пароль указан неверно.',USERNAME_EXISTS:'Такой логин уже занят.',LAST_ADMIN:'Нельзя: в организации не останется ни одного включённого администратора.',SEGMENT_DISCOVERY_RUNNING:'По сегменту уже идёт обнаружение — дождитесь окончания (ход — в «Обнаружение → Запуски») или остановите его.',SEGMENT_HAS_HOSTS:'В сегменте есть найденные узлы, цели или установки: сменить сеть и удалить нельзя — только отключить.'};
// UserError — понятное пользователю сообщение, сформированное в интерфейсе (не текст исключения)
export class UserError extends Error{}
export function errorMessage(error:unknown){if(error instanceof UserError)return error.message;return error instanceof ApiError?(messages[error.code]??'Не удалось выполнить запрос. Повторите позже.'):'Не удалось выполнить запрос. Повторите позже.'}
// №191: ответ больше лимита — INVALID_RESPONSE; разделы профиля хоста (routes_ports KVM-хоста — тысячи строк) — до 24 МБ
async function call<T>(path:string,name:string|undefined,init:RequestInit&{maxBytes?:number}={}):Promise<T>{
 let response:Response;
 const {maxBytes:_m,...req}=init;void _m;
 try{response=await fetch(path,{...req,credentials:'same-origin',cache:'no-store',signal:req.signal??AbortSignal.timeout(15000),headers:{Accept:'application/json',...(req.body?{'Content-Type':'application/json'}:{}),...req.headers}})}catch{throw new ApiError(0,'NETWORK_ERROR')}
 const raw=await response.text();if(raw.length>(init.maxBytes??4194304))throw new ApiError(response.status,'RESPONSE_TOO_LARGE');
 let value:unknown;try{value=raw?JSON.parse(raw):undefined}catch{throw new ApiError(response.status,'INVALID_RESPONSE')}
 if(!response.ok){const error=value as {code?:string;request_id?:string}|undefined;throw new ApiError(response.status,error?.code??'REQUEST_FAILED',error?.request_id)}
 if(name){const check=validators[name];if(!check?.(value))throw new ApiError(response.status,'INVALID_RESPONSE')}
 return value as T;
}
// C56.03 — лицензия (contracts/c56-license.schema.json)
export type LicenseModule='discovery'|'platforms'|'monitoring'|'warehouse'|'itsm'|'integrations'|'search'|'scale';
export type LicenseUsage={kind:'builtin_trial'|'trial'|'commercial';mode:'active'|'grace'|'read_only';customer:string;license_id:string;expires_at:string;read_only_at:string;modules:LicenseModule[];limits:{assets:number;sites:number};tenant_id:string;center_version:string;assets:number;sites:number;assets_waiting:number;assets_warn:boolean;sites_warn:boolean};
// C51 — обнаружения (contracts/c51-discovery.schema.json)
export type DiscoveryProbe='tcp'|'arp'|'icmp';
export type DiscoveryRun={run_id:string;network_id:string;trigger:'manual'|'schedule'|'all'|'site_schedule'|'scan'|'new_segment';requested_by:string;requested_at:string;state:'queued'|'running'|'done'|'failed';finished_at:string|null;addresses:number|null;found:number|null;new_hosts:number|null;missing:number|null;errors:string[]};
export type DiscoveryNetwork={network_id:string;site_id:string;collector_id:string;name:string;cidr:string;probes:DiscoveryProbe[];schedule_minutes:number|null;active:boolean;auto_collect:boolean;revision:string;last_run:DiscoveryRun|null;present_hosts:number;missing_hosts:number};
export type DiscoveryNetworkPage={items:DiscoveryNetwork[];limits:{max_prefix:number;rate_per_second:number;min_schedule_minutes:number;miss_after:number;tcp_ports:number[]}};
export type DiscoveryHost={ip:string;mac:string|null;ports:number[];icmp:boolean;first_seen:string;last_seen:string;state:'present'|'missing';misses:number;missing_since:string|null;ptr_name:string|null;asset_uid:string|null};
export type WLocation={location_id:string;site_id:string;parent_id:string|null;kind:'warehouse'|'bin'|'repair';name:string;active:boolean};
export type WItem={item_id:string;name:string;kind:'serial'|'quantity';unit:string;category:string|null;active:boolean;compatible_models:string[]};
export type WUnit={unit_id:string;item_id:string;item_name:string;serial:string;inventory_no:string|null;asset_uid:string|null;state:'in_stock'|'reserved'|'issued'|'installed'|'in_repair'|'written_off'|'lost';location_id:string|null;holder_id:string|null;installed_on:string|null;installed_name?:string};
export type WStock={item_id:string;item_name:string;unit:string;location_id:string;quantity:number;reserved:number};
export type WMovement={movement_id:string;kind:'receive'|'issue'|'return'|'transfer'|'repair_out'|'repair_in'|'install'|'remove'|'write_off'|'adjust'|'reverse';act_no:string;occurred_at:string;actor_ref:string;actor_name:string|null;basis:string;note:string|null;from_location:string|null;to_location:string|null;from_holder:string|null;to_holder:string|null;asset_uid:string|null;asset_name?:string;reverses:string|null;compat_override:boolean;lines:{line_no:number;item_id:string;item_name:string;unit:string;unit_id:string|null;serial:string|null;inventory_no:string|null;quantity:number}[]|null};
export type WReservation={reservation_id:string;unit_id:string|null;item_id:string|null;location_id:string|null;quantity:number|null;holder_id:string;basis:string;expires_at:string;state:'active'|'fulfilled'|'cancelled'|'expired';created_by:string;created_at:string;label:string};
export type WInventory={inventory_id:string;location_id:string;act_no:string;basis:string;state:'open'|'closed'|'cancelled';started_at:string;started_by:string;closed_at:string|null;shortage_movement:string|null;surplus_movement:string|null};
export type WInventoryDetail=WInventory&{lines:{item_id:string;item_name:string;unit:string;unit_id:string|null;serial:string|null;expected:number;counted:number|null;result:'ok'|'shortage'|'surplus'|'elsewhere';where:string|null}[]};
export type WOperation={kind:Exclude<WMovement['kind'],'adjust'|'reverse'>;basis:string;note?:string;from_location?:string;to_location?:string;from_holder?:string;to_holder?:string;asset_uid?:string;reservation_id?:string;compat_override?:boolean;lines:{unit_id?:string;item_id?:string;quantity?:number;serial?:string;inventory_no?:string}[]};
export type TicketKind='incident'|'request'|'change'|'problem';
export type Ticket={ticket_id:string;kind:TicketKind;number:string;title:string;description:string;impact:number;urgency:number;priority:number;state:string;requester_id:string|null;assignee_id:string|null;team_id:string|null;resolution:string|null;workaround:string|null;reopen_count:number;created_by:string;created_at:string;updated_at:string;resolved_at:string|null;closed_at:string|null;revision:string;sla:SlaTimer[]};
export type SlaTimer={metric:'response'|'resolution';target_minutes:number;elapsed_minutes:number;status:'running'|'paused'|'warning'|'breached'|'met'|'missed';due_at:string|null;warned_at:string|null;breached_at:string|null};
export type SlaSettings={hours:{timezone:string;days:number[];start_minute:number;end_minute:number;warn_percent:number};policies:{kind:'incident'|'request';priority:number;response_minutes:number;resolution_minutes:number}[];revision:string};
export type TicketDetail=Ticket&{allowed_transitions:string[];links:{target_kind:'asset'|'service'|'ticket'|'movement';target_id:string;label:string}[];events:{event_id:string;kind:string;public:boolean;detail:Record<string,unknown>;text:string|null;actor_ref:string;occurred_at:string}[];workarounds:string[];request:TicketRequest|null;change:TicketChange|null};
export type ChangeWindow={starts_at:string;ends_at:string;risk:'low'|'medium'|'high';plan:string;rollback_plan:string;conflicts_confirmed:boolean};
export type TicketChange={window:ChangeWindow|null;approval:TicketRequest['approval'];conflicts:{ticket_id:string;number:string;title:string;state:string;starts_at:string;ends_at:string}[]};
export type CalendarEntry={ticket_id:string;number:string;title:string;state:string;risk:ChangeWindow['risk'];starts_at:string;ends_at:string;targets:{target_kind:string;target_id:string;label:string}[]};
export type CatalogField={key:string;label:string;type:'text'|'textarea'|'select';required:boolean;options:string[]};
export type CatalogItem={item_id:string;name:string;description:string;form:CatalogField[];approver_id:string|null;team_id:string|null;warehouse_item_id:string|null;active:boolean;revision:string};
export type TicketRequest={catalog_item_id:string;catalog_name:string;form_values:Record<string,string>;approver_id:string|null;warehouse_item_id:string|null;approval:{approver_id:string|null;decision:'approved'|'rejected';comment:string|null;decided_by:string;decided_at:string}|null};
export type AssetPresence={asset_uid:string;miss_after:number;state:'present'|'missing'|'unknown';items:{network_id:string;network_name:string;ip:string;state:'present'|'missing';misses:number;first_seen:string;last_seen:string;missing_since:string|null}[]};
export type DiscoveryHostEvent={ip:string;kind:'appeared'|'missing'|'returned';run_id:string;at:string};
export type CollectKind='ssh'|'winrm'|'snmp'|'vsphere'|'ovirt'|'proxmox'|'redfish'|'kubernetes'|CloudProvider;
// C58.14 (макет 36): облака РФ — учётные записи собирает центр
export type CloudProvider='yandex_cloud'|'vk_cloud'|'sber_cloud';
export type PlatformSourceRow={id:string;kind:'target'|'cloud'|'directory'|'hypervisor';platform:'vsphere'|'ovirt'|'proxmox'|'redfish'|'kubernetes'|CloudProvider|'ad'|'kvm'|'hyperv';name:string;site:string|null;state:'ok'|'stale'|'error'|'pending'|'disabled';error:string|null;last_collected_at:string|null;vms:number;instance_id:string|null};
export type PlatformSourceList={items:PlatformSourceRow[];summary:{platforms:number;clouds:number;vms:number;errors:number}};
export type CloudCounts={vms?:number;disks?:number;networks?:number;subnets?:number;security_groups?:number;addresses?:number};
export type CloudAccount={account_id:string;provider:CloudProvider;name:string;credential_id:string;credential_name:string;credential_username:string;scopes:string[];region:string|null;interval_seconds:number;state:'active'|'disabled';collect_requested_at:string|null;last_attempt_at:string|null;last_collected_at:string|null;last_error:string|null;org:string|null;scope_names:Record<string,string>;counts:CloudCounts;instance_id:string|null;revision:string};
export type CloudAccountInput={provider:CloudProvider;name:string;credential_id:string;scopes:string[];region?:string;interval_seconds?:number};
export type CloudCheck={ok:boolean;error:string|null;org:string;scopes:{id:string;name:string}[]};
export type CredentialScope={all:boolean;collector_ids:string[];network_ids:string[]};
export type CollectCredential={credential_id:string;name:string;kind:CollectKind;username:string;active:boolean;revision:string;secret_changed_at:string;targets:number;public_key:string|null;purpose:'collect'|'install';scope:{all:boolean;collector_ids:string[];network_ids:string[]}};
export type CollectSecret={password?:string;private_key?:string;passphrase?:string;auth_protocol?:string;auth_key?:string;priv_protocol?:string;priv_key?:string;community?:string;generate?:boolean};
export type WinRMTrust={configured:boolean;revision:string;updated_at:string|null;certificates:{subject:string;issuer:string;not_after:string;sha256:string}[];targets:number};
export type RemoteTarget={target_id:string;collector_id:string;network_id:string|null;address:string;kind:CollectKind;port:number;credential_id:string;host_key_sha256:string|null;host_key_origin:'admin'|'first_use'|null;tls_server_name:string|null;tls_cert_sha256:string|null;tls_cert_origin:'admin'|'domain_ca'|'first_use'|null;winrm_transport:'https'|'http_kerberos'|'wmi'|null;collect_requested_at:string|null;interval_seconds:number;agent_source_id:string|null;state:'pending'|'active'|'disabled';last_collected_at:string|null;last_error:string|null;revision:string};
export const api={
 login:(username:string,password:string)=>call<Session>('/api/v1/auth/sessions','Session',{method:'POST',body:JSON.stringify({username,password})}),
 // №159: первый вход по разовому паролю — смена пароля без сессии, ответ — обычная сессия
 passwordChange:(username:string,current:string,next:string)=>call<Session>('/api/v1/auth/password-change','Session',{method:'POST',body:JSON.stringify({username,current_password:current,new_password:next})}),
 changeOwnPassword:(csrf:string,current:string,next:string)=>call<void>('/api/v1/auth/password',undefined,{method:'POST',body:JSON.stringify({current_password:current,new_password:next}),headers:{'X-CSRF-Token':csrf}}),
 logout:(csrf:string)=>call<void>('/api/v1/auth/session',undefined,{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 assets:(cursor:string|null=null)=>call<AssetPage>('/api/v1/assets?limit=50'+(cursor?'&cursor='+encodeURIComponent(cursor):''),'AssetPage'),
 asset:(uid:string)=>call<Asset>('/api/v1/assets/'+encodeURIComponent(uid),'Asset'),
 inventory:(uid:string)=>call<InventoryDetail>('/api/v1/assets/'+encodeURIComponent(uid)+'/inventory','InventoryDetail'),
 profile:(source:string)=>call<SourceProfile>('/api/v1/sources/'+encodeURIComponent(source)+'/profile','SourceProfile'),
 records12:(uid:string,section:string,cursor:string|null=null)=>call<RecordPage12>('/api/v1/assets/'+encodeURIComponent(uid)+'/inventory/facts/'+encodeURIComponent(section)+'?limit=100'+(cursor?'&cursor='+encodeURIComponent(cursor):''),'RecordFactPage12'),
 conflicts:(state:string,cursor:string|null=null)=>call<ConflictPage>('/api/v1/reconciliation/conflicts?state='+encodeURIComponent(state)+'&limit=50'+(cursor?'&cursor='+encodeURIComponent(cursor):''),'ConflictPage'),
 resolveConflict:(id:string,csrf:string,body:{action:string;asset_uid?:string;revision?:string})=>call<ConflictResult>('/api/v1/reconciliation/conflicts/'+encodeURIComponent(id)+'/resolve','ConflictResult',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 wLocations:()=>call<{items:WLocation[]}>('/api/v1/warehouse/locations','WLocationList'),
 wItems:()=>call<{items:WItem[]}>('/api/v1/warehouse/items','WItemList'),
 wUnits:(f:{state?:string;holder?:string;location?:string;asset?:string;q?:string})=>{const q=new URLSearchParams(Object.entries(f).filter(([,v])=>v) as [string,string][]).toString();return call<{items:WUnit[]}>('/api/v1/warehouse/units'+(q?'?'+q:''),'WUnitList')},
 wStock:(location:string)=>call<{items:WStock[]}>('/api/v1/warehouse/stock'+(location?'?location='+encodeURIComponent(location):''),'WStockList'),
 wMovements:(f:{asset?:string;unit?:string}={})=>{const q=new URLSearchParams(Object.entries(f).filter(([,v])=>v) as [string,string][]).toString();return call<{items:WMovement[]}>('/api/v1/warehouse/movements'+(q?'?'+q:''),'WMovementList')},
 wMovement:(id:string)=>call<WMovement>('/api/v1/warehouse/movements/'+encodeURIComponent(id),'WMovement'),
 wMove:(csrf:string,op:WOperation)=>call<WMovement>('/api/v1/warehouse/movements','WMovement',{method:'POST',body:JSON.stringify(op),headers:{'X-CSRF-Token':csrf}}),
 wReverse:(csrf:string,id:string,basis:string)=>call<WMovement>('/api/v1/warehouse/movements/'+encodeURIComponent(id)+'/reverse','WMovement',{method:'POST',body:JSON.stringify({basis}),headers:{'X-CSRF-Token':csrf}}),
 wReservations:()=>call<{items:WReservation[]}>('/api/v1/warehouse/reservations','WReservationList'),
 wReserve:(csrf:string,b:{unit_id?:string;item_id?:string;location_id?:string;quantity?:number;holder_id:string;basis:string;expires_at:string})=>call<WReservation>('/api/v1/warehouse/reservations','WReservation',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 wCancelReservation:(csrf:string,id:string)=>call<WReservation>('/api/v1/warehouse/reservations/'+encodeURIComponent(id)+'/cancel','WReservation',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 wInventories:()=>call<{items:WInventory[]}>('/api/v1/warehouse/inventories','WInventoryList'),
 wInventory:(id:string)=>call<WInventoryDetail>('/api/v1/warehouse/inventories/'+encodeURIComponent(id),'WInventoryDetail'),
 wStartInventory:(csrf:string,location_id:string,basis:string)=>call<WInventoryDetail>('/api/v1/warehouse/inventories','WInventoryDetail',{method:'POST',body:JSON.stringify({location_id,basis}),headers:{'X-CSRF-Token':csrf}}),
 wCount:(csrf:string,id:string,b:{serials:{item_id:string;serial:string}[];quantities:{item_id:string;quantity:number}[]})=>call<WInventoryDetail>('/api/v1/warehouse/inventories/'+encodeURIComponent(id)+'/count','WInventoryDetail',{method:'PUT',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 wInventoryAction:(csrf:string,id:string,verb:'close'|'cancel')=>call<WInventoryDetail>('/api/v1/warehouse/inventories/'+encodeURIComponent(id)+'/'+verb,'WInventoryDetail',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 wSetCompatibility:(csrf:string,item:string,models:string[])=>call<WItem>('/api/v1/warehouse/items/'+encodeURIComponent(item)+'/compatibility','WItem',{method:'PUT',body:JSON.stringify({compatible_models:models}),headers:{'X-CSRF-Token':csrf}}),
 wCompatibility:(item:string,asset:string)=>call<{compatible:boolean|null;asset_model:string}>('/api/v1/warehouse/compatibility?item='+encodeURIComponent(item)+'&asset='+encodeURIComponent(asset),'WCompatibility'),
 wCreateLocation:(csrf:string,b:{site_id:string;kind:WLocation['kind'];name:string;parent_id?:string})=>call<WLocation>('/api/v1/warehouse/locations','WLocation',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 wCreateItem:(csrf:string,b:{name:string;kind:WItem['kind'];unit:string;category?:string})=>call<WItem>('/api/v1/warehouse/items','WItem',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 restoreSession:()=>call<{user_id:string;tenant_id:string;roles:string[];expires_at:string;csrf_token:string}>('/api/v1/auth/session-restore','RestoredSession'),
 portalLogin:(login:string,password:string)=>call<{user_id:string;tenant_id:string;roles:['requester'];expires_at:string;csrf_token:string}>('/api/v1/auth/directory-sessions','PortalSession',{method:'POST',body:JSON.stringify({login,password})}),
 sla:()=>call<SlaSettings>('/api/v1/itsm/sla','SLASettings'),
 saveSla:(csrf:string,b:SlaSettings)=>call<SlaSettings>('/api/v1/itsm/sla','SLASettings',{method:'PUT',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 changeCalendar:(from:string,to:string)=>call<{items:CalendarEntry[]}>('/api/v1/itsm/changes/calendar?from='+encodeURIComponent(from)+'&to='+encodeURIComponent(to),'CalendarList'),
 catalog:()=>call<{items:CatalogItem[]}>('/api/v1/itsm/catalog','CatalogList'),
 saveCatalog:(csrf:string,b:Omit<CatalogItem,'item_id'|'revision'>&{revision?:string},id?:string)=>call<CatalogItem>('/api/v1/itsm/catalog'+(id?'/'+encodeURIComponent(id):''),'CatalogItem',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 announcements:()=>call<AnnouncementList>('/api/v1/announcements','AnnouncementList'),
 saveAnnouncement:(csrf:string,b:AnnouncementInput,id?:string)=>call<AnnouncementList>('/api/v1/announcements'+(id?'/'+encodeURIComponent(id):''),'AnnouncementList',{method:id?'PUT':'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 closeAnnouncement:(csrf:string,id:string,revision:string)=>call<AnnouncementList>('/api/v1/announcements/'+encodeURIComponent(id)+'/close','AnnouncementList',{method:'POST',body:JSON.stringify({revision}),headers:{'X-CSRF-Token':csrf}}),
 portalAnnouncements:()=>call<{items:PortalAnnouncement[]}>('/api/v1/portal/announcements','PortalAnnouncementList'),
 portalCatalog:()=>call<{items:CatalogItem[]}>('/api/v1/portal/catalog','CatalogList'),
 portalRequest:(csrf:string,b:{catalog_item_id:string;form_values:Record<string,string>;urgency:number})=>call<TicketDetail>('/api/v1/portal/requests','TicketDetail',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 portalApprovals:()=>call<{items:Ticket[]}>('/api/v1/portal/approvals','TicketList'),
 portalApprove:(csrf:string,id:string,b:{revision:string;approve:boolean;comment:string})=>call<TicketDetail>('/api/v1/portal/tickets/'+encodeURIComponent(id)+'/approve','TicketDetail',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 portalTickets:()=>call<{items:Ticket[]}>('/api/v1/portal/tickets','TicketList'),
 portalTicket:(id:string)=>call<TicketDetail>('/api/v1/portal/tickets/'+encodeURIComponent(id),'TicketDetail'),
 portalCreate:(csrf:string,b:{title:string;description:string;urgency:number})=>call<TicketDetail>('/api/v1/portal/tickets','TicketDetail',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 portalAction:(csrf:string,id:string,action:'comments'|'confirm',b:Record<string,unknown>)=>call<TicketDetail>('/api/v1/portal/tickets/'+encodeURIComponent(id)+'/'+action,'TicketDetail',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 tickets:(f:{kind?:string;state?:string;mine?:boolean;q?:string})=>{const q=new URLSearchParams();if(f.kind)q.set('kind',f.kind);if(f.state)q.set('state',f.state);if(f.mine)q.set('mine','true');if(f.q)q.set('q',f.q);const qs=q.toString();return call<{items:Ticket[]}>('/api/v1/itsm/tickets'+(qs?'?'+qs:''),'TicketList')},
 ticket:(id:string)=>call<TicketDetail>('/api/v1/itsm/tickets/'+encodeURIComponent(id),'TicketDetail'),
 createTicket:(csrf:string,b:{kind:TicketKind;title:string;description:string;impact:number;urgency:number;requester_id?:string;asset_uid?:string;service_uid?:string})=>call<TicketDetail>('/api/v1/itsm/tickets','TicketDetail',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 ticketAction:(csrf:string,id:string,action:'transition'|'assign'|'comments'|'links'|'approve'|'fulfill'|'window',b:Record<string,unknown>)=>call<TicketDetail>('/api/v1/itsm/tickets/'+encodeURIComponent(id)+'/'+action,'TicketDetail',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 assetPresence:(uid:string)=>call<AssetPresence>('/api/v1/assets/'+encodeURIComponent(uid)+'/presence','AssetPresence'),
 sourceRecords:(uid:string)=>call<SourceRecordPage>('/api/v1/assets/'+encodeURIComponent(uid)+'/source-records','SourceRecordPage'),
 mergeAssets:(csrf:string,body:{target_asset_uid:string;absorbed_asset_uid:string;target_version?:string})=>call<AssetOperation>('/api/v1/assets/merge','AssetOperation',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf},signal:AbortSignal.timeout(130000)}),
 splitAsset:(uid:string,csrf:string,body:{source_record_keys:string[];target_asset_uid?:string;version?:string})=>call<AssetOperation>('/api/v1/assets/'+encodeURIComponent(uid)+'/split','AssetOperation',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf},signal:AbortSignal.timeout(130000)}),
 registrationCodes:()=>call<{items:RegistrationCode[];center_fingerprint:string;center_url?:string}>('/api/v1/registration-codes','RegistrationCodeList'),
 createRegistrationCode:(csrf:string,b:{source_kind:'agent'|'collector';site_id:string;collector_source_id?:string;inventory_platform?:string;max_uses:number;ttl_hours:number;comment:string})=>call<RegistrationCode>('/api/v1/registration-codes','RegistrationCode',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 revokeRegistrationCode:(csrf:string,id:string)=>call<RegistrationCode>('/api/v1/registration-codes/'+encodeURIComponent(id)+'/revoke','RegistrationCode',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 installers:()=>call<InstallerList>('/api/v1/installers','InstallerList'), // C52.04: файлы установки выпуска
 registrationUses:(id:string)=>call<{items:{source_id:string;hostname:string;registered_at:string}[]}>('/api/v1/registration-codes/'+encodeURIComponent(id)+'/uses','RegistrationUseList'),
 portableScopes:()=>call<{tenant_id:string;items:PortableScope[];encryption:PortableEncryption|null;encryption_available:boolean}>('/api/v1/sources/portable-scopes','PortableScopeList'),
 enablePortableEncryption:(csrf:string)=>call<PortableEncryption>('/api/v1/sources/portable-encryption','PortableEncryption',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 registerPortable:(csrf:string,body:{site_id:string;scope_id:string;source_id:string;generation_id:string;public_key:string})=>call<{source_id:string;key_id:string}>('/api/v1/sources/portable','PortableRegistered',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 portableDiscovery:(source:string,outcome='')=>call<{hosts:PortableDiscoveryHost[]}>('/api/v1/sources/'+encodeURIComponent(source)+'/portable-discovery'+(outcome?'?outcome='+encodeURIComponent(outcome):''),'PortableDiscoveryList'),
 importPortable:(csrf:string,source:string,file:File)=>call<PortableReport>('/api/v1/sources/'+encodeURIComponent(source)+'/portable-import','PortableReport',{method:'POST',body:file,signal:AbortSignal.timeout(300000),headers:{'Content-Type':'application/zip','X-CSRF-Token':csrf}}),
 retireAsset:(uid:string,csrf:string,reason:string)=>call<AssetCMDB>('/api/v1/assets/'+encodeURIComponent(uid)+'/retire','AssetCMDB',{method:'POST',body:JSON.stringify({reason}),headers:{'X-CSRF-Token':csrf}}),
 restoreAsset:(uid:string,csrf:string)=>call<AssetCMDB>('/api/v1/assets/'+encodeURIComponent(uid)+'/restore','AssetCMDB',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 retiredAssets:()=>call<{tenant_id:string;items:RetiredAsset[]}>('/api/v1/retired-assets','RetiredAssetList'),
 assetCMDB:(uid:string)=>call<AssetCMDB>('/api/v1/assets/'+encodeURIComponent(uid)+'/cmdb','AssetCMDB'),
 setAssetClass:(uid:string,csrf:string,body:{asset_class:AssetClassName|null;revision:string})=>call<AssetCMDB>('/api/v1/assets/'+encodeURIComponent(uid)+'/classification','AssetCMDB',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 software:(uid:string,filter:string,cursor:string|null)=>call<SoftwarePage>('/api/v1/assets/'+encodeURIComponent(uid)+'/software?limit=100'+(filter?'&filter='+encodeURIComponent(filter):'')+(cursor?'&cursor='+encodeURIComponent(cursor):''),'SoftwarePage'),
 components:(uid:string)=>call<ComponentList>('/api/v1/assets/'+encodeURIComponent(uid)+'/components','ComponentList'),
 products:(q:string)=>call<ProductList>('/api/v1/software'+(q?'?q='+encodeURIComponent(q):''),'ProductList',{maxBytes:24<<20}),
 rsmSiteHealth:()=>call<{items:{site_id:string;name:string;hosts:number;green:number;yellow:number;red:number;grey:number;systems:{service_uid:string;name:string;criticality:string;hosts:number;green:number;yellow:number;red:number;grey:number}[]}[]}>('/api/v1/rsm/health/sites','RSMSiteHealthList'),
 rsmOverview:()=>call<RSMOverview>('/api/v1/rsm/overview','RSMOverview'),
 rsmSummary:(kind:RSMSummaryKind,id:string,site?:string)=>{const q=new URLSearchParams({kind});if(id)q.set('id',id);if(site)q.set('site',site);return call<RSMNodeSummary>('/api/v1/rsm/summary?'+q.toString(),'RSMNodeSummary')},
 rsmSystems:(f:RSMSystemQuery)=>{const q=new URLSearchParams({limit:String(f.limit??100),offset:String(f.offset??0)});if(f.color)q.set('color',f.color);if(f.criticality?.length)q.set('criticality',f.criticality.join(','));if(f.env)q.set('env',f.env);if(f.label)q.set('label',f.label);if(f.fields)q.set('fields',f.fields);if(f.direction)q.set('direction',f.direction);if(f.problems)q.set('problems','true');if(f.no_owner)q.set('no_owner','true');if(f.q)q.set('q',f.q);return call<RSMSystemPage>('/api/v1/rsm/systems?'+q.toString(),'RSMSystemPage')},
 labels:(retired=false)=>call<{items:Label[]}>('/api/v1/labels'+(retired?'?retired=true':''),'RSMLabelPage'),
 hostViews:()=>call<{items:HostView[]}>('/api/v1/host-views','RSMHostViewList'),
 createHostView:(csrf:string,body:HostViewInput)=>call<{items:HostView[]}>('/api/v1/host-views','RSMHostViewList',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 updateHostView:(csrf:string,id:string,body:HostViewInput&{revision:string})=>call<{items:HostView[]}>('/api/v1/host-views/'+encodeURIComponent(id),'RSMHostViewList',{method:'PUT',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 deleteHostView:(csrf:string,id:string,revision:string)=>call<{items:HostView[]}>('/api/v1/host-views/'+encodeURIComponent(id)+'?revision='+encodeURIComponent(revision),'RSMHostViewList',{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 checkHostView:(csrf:string,filter:Record<string,string>,condition:Record<string,string>)=>call<{hosts:number}>('/api/v1/host-views/check','RSMHostViewCheck',{method:'POST',body:JSON.stringify({filter,condition}),headers:{'X-CSRF-Token':csrf}}),
 saveHostViewRule:(csrf:string,view:string,body:HostViewRuleInput,old?:HostViewRule)=>call<{items:HostView[]}>('/api/v1/host-views/'+encodeURIComponent(view)+'/rules'+(old?'/'+encodeURIComponent(old.rule_id):''),'RSMHostViewList',{method:old?'PUT':'POST',body:JSON.stringify(old?{...body,revision:old.revision}:body),headers:{'X-CSRF-Token':csrf}}),
 deleteHostViewRule:(csrf:string,view:string,r:HostViewRule)=>call<{items:HostView[]}>('/api/v1/host-views/'+encodeURIComponent(view)+'/rules/'+encodeURIComponent(r.rule_id)+'?revision='+encodeURIComponent(r.revision),'RSMHostViewList',{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 hostViewSubscription:(view:string)=>call<ViewSubscriptionCard>('/api/v1/host-views/'+encodeURIComponent(view)+'/subscription','RSMHostViewSubscriptionCard'),
 saveHostViewSubscription:(csrf:string,view:string,body:ViewSubscription)=>call<ViewSubscriptionCard>('/api/v1/host-views/'+encodeURIComponent(view)+'/subscription','RSMHostViewSubscriptionCard',{method:'PUT',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 deleteHostViewSubscription:(csrf:string,view:string,revision:string)=>call<ViewSubscriptionCard>('/api/v1/host-views/'+encodeURIComponent(view)+'/subscription?revision='+encodeURIComponent(revision),'RSMHostViewSubscriptionCard',{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 testHostViewSubscription:(csrf:string,name:string,body:ViewSubscription)=>call<{items:MailTestResult[]}>('/api/v1/host-views/subscription/test','RSMHostViewTestResult',{method:'POST',body:JSON.stringify({name,...body}),headers:{'X-CSRF-Token':csrf}}),
 assetFields:()=>call<{items:AssetField[]}>('/api/v1/asset-fields','RSMAssetFieldList'),
 saveAssetField:(csrf:string,body:AssetFieldInput,id?:string,revision?:string)=>call<{items:AssetField[]}>('/api/v1/asset-fields'+(id?'/'+encodeURIComponent(id):''),'RSMAssetFieldList',{method:id?'PUT':'POST',body:JSON.stringify(id?{...body,revision}:body),headers:{'X-CSRF-Token':csrf}}),
 deleteAssetField:(csrf:string,id:string,revision:string)=>call<{items:AssetField[]}>('/api/v1/asset-fields/'+encodeURIComponent(id)+'?revision='+encodeURIComponent(revision),'RSMAssetFieldList',{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 objectFields:(kind:FieldObject,id:string)=>call<ObjectFieldValues>('/api/v1/asset-fields/objects/'+kind+'/'+encodeURIComponent(id),'RSMObjectFieldValues'),
 setObjectFields:(kind:FieldObject,id:string,csrf:string,values:Record<string,string>)=>call<ObjectFieldValues>('/api/v1/asset-fields/objects/'+kind+'/'+encodeURIComponent(id),'RSMObjectFieldValues',{method:'PUT',body:JSON.stringify({values}),headers:{'X-CSRF-Token':csrf}}),
 createLabel:(csrf:string,body:{name:string;color:LabelColor})=>call<Label>('/api/v1/labels','RSMLabel',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 patchLabel:(id:string,csrf:string,body:{revision:string;name?:string;color?:LabelColor;retired?:boolean})=>call<Label>('/api/v1/labels/'+encodeURIComponent(id),'RSMLabel',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 setLabels:(kind:LabelObjectKind,id:string,csrf:string,ids:string[])=>call<{object_kind:LabelObjectKind;object_id:string;labels:LabelRef[]}>('/api/v1/labels/objects/'+kind+'/'+encodeURIComponent(id),'RSMObjectLabels',{method:'PUT',body:JSON.stringify({label_ids:ids}),headers:{'X-CSRF-Token':csrf}}),
 rsmSystemCard:(uid:string)=>call<RSMSystemCard>('/api/v1/rsm/systems/'+encodeURIComponent(uid)+'/card','RSMSystemCard'),
 rsmComponentCard:(id:string,f:{q?:string;site?:string;color?:string;offset?:number})=>{const p=new URLSearchParams({limit:'100',offset:String(f.offset??0)});if(f.q)p.set('q',f.q);if(f.site)p.set('site',f.site);if(f.color)p.set('color',f.color);return call<RSMComponentCard>('/api/v1/rsm/components/'+encodeURIComponent(id)+'/card?'+p.toString(),'RSMComponentCard')},
 rsmNav:()=>call<RSMNav>('/api/v1/rsm/nav','RSMNav'),
 rsmComponents:(q:string,offset:number,filter='')=>call<{items:RSMComponentRow[];total:number;offset:number;next_offset:number|null;counters:{total:number;critical:number;deviating:number;no_baseline:number;no_hosts:number}}>('/api/v1/rsm/components?limit=100&offset='+offset+(q?'&q='+encodeURIComponent(q):'')+(filter?'&filter='+filter:''),'RSMComponentPage'),
 rsmCollect:(kind:'systems'|'components',id:string,csrf:string)=>call<RSMCollectResult>('/api/v1/rsm/'+kind+'/'+encodeURIComponent(id)+'/collect','RSMCollectResult',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 rsmSoftware:(kind:'systems'|'components',id:string,q:string)=>call<RSMSoftwarePage>('/api/v1/rsm/'+kind+'/'+encodeURIComponent(id)+'/software'+(q?'?q='+encodeURIComponent(q):''),'RSMSoftwarePage'),
 rsmTickets:(kind:'systems'|'components',id:string)=>call<RSMTicketList>('/api/v1/rsm/'+kind+'/'+encodeURIComponent(id)+'/tickets','RSMTicketList'),
 rsmPatchComponent:(id:string,csrf:string,body:{revision:string;role?:string;critical?:boolean;baseline?:Record<string,unknown>;min_hosts?:number})=>call<RSMComponent>('/api/v1/rsm/components/'+encodeURIComponent(id),'RSMComponent',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 rsmComponentChanges:(id:string)=>call<{changes:RSMChange[];total:number}>('/api/v1/rsm/components/'+encodeURIComponent(id)+'/changes','RSMChangeList'),
 assetTickets:(uid:string)=>call<RSMTicketList>('/api/v1/assets/'+encodeURIComponent(uid)+'/tickets','RSMTicketList'),
 sourcesOverview:(ids:string[])=>call<{items:SourceOverview[]}>('/api/v1/sources/overview?ids='+ids.map(encodeURIComponent).join(','),'RSMSourceOverviewList'),
 assetCollect:(uid:string,csrf:string)=>call<RSMCollectResult>('/api/v1/assets/'+encodeURIComponent(uid)+'/collect','RSMCollectResult',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 hostOverview:(uid:string)=>call<HostOverview>('/api/v1/assets/'+encodeURIComponent(uid)+'/overview','RSMHostOverview'),
 hostMetrics:(uid:string,range:MetricRange)=>call<HostMetrics>('/api/v1/assets/'+encodeURIComponent(uid)+'/metrics?range='+range,'HostMetrics'),
 alarms:(f:AlarmQuery)=>{const q=new URLSearchParams({state:f.state??'open',limit:String(f.limit??100),offset:String(f.offset??0)});for(const k of ['severity','asset','system','criticality','view'] as const){const v=f[k];if(v)q.set(k,v)}return call<AlarmPage>('/api/v1/monitoring/alarms?'+q,'AlarmPage')},
 alarm:(id:string)=>call<AlarmDetail>('/api/v1/monitoring/alarms/'+encodeURIComponent(id),'AlarmDetail'),
 alarmAck:(id:string,csrf:string,revision:string)=>call<AlarmDetail>('/api/v1/monitoring/alarms/'+encodeURIComponent(id)+'/acknowledge','AlarmDetail',{method:'POST',body:JSON.stringify({revision}),headers:{'X-CSRF-Token':csrf}}),
 alarmSilence:(id:string,csrf:string,revision:string,minutes:number)=>call<AlarmDetail>('/api/v1/monitoring/alarms/'+encodeURIComponent(id)+'/silence','AlarmDetail',{method:'POST',body:JSON.stringify({revision,minutes}),headers:{'X-CSRF-Token':csrf}}),
 thresholds:()=>call<{items:Threshold[];settings:MonitoringSettings;metrics_configured:boolean}>('/api/v1/monitoring/thresholds','ThresholdList'),
 saveThreshold:(csrf:string,t:Omit<Threshold,'rule_id'|'scope_name'|'built_in'|'revision'>)=>call<Threshold>('/api/v1/monitoring/thresholds','Threshold',{method:'PUT',body:JSON.stringify(t),headers:{'X-CSRF-Token':csrf}}),
 retireThreshold:(id:string,csrf:string)=>call<{done:boolean}>('/api/v1/monitoring/thresholds/'+encodeURIComponent(id)+'/retire',undefined,{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 monitoringOverview:()=>call<MonitoringOverview>('/api/v1/monitoring/overview','MonitoringOverview'),
 monitoringWindows:()=>call<MonitoringWindowList>('/api/v1/monitoring/windows','MonitoringWindowList'),
 saveWindow:(csrf:string,w:MonitoringWindow)=>call<{window_id:string}>('/api/v1/monitoring/windows',undefined,{method:'PUT',body:JSON.stringify(w),headers:{'X-CSRF-Token':csrf}}),
 retireWindow:(id:string,csrf:string)=>call<{done:boolean}>('/api/v1/monitoring/windows/'+encodeURIComponent(id)+'/retire',undefined,{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 saveMonitoringSettings:(csrf:string,s:MonitoringSettings)=>call<MonitoringSettings>('/api/v1/monitoring/settings','MonitoringSettings',{method:'PUT',body:JSON.stringify(s),headers:{'X-CSRF-Token':csrf}}),
 incidentRules:()=>call<{items:IncidentRule[]}>('/api/v1/monitoring/incident-rules','IncidentRuleList'),
 saveIncidentRule:(csrf:string,r:IncidentRule)=>call<{rule_id:string}>('/api/v1/monitoring/incident-rules',undefined,{method:'PUT',body:JSON.stringify(r),headers:{'X-CSRF-Token':csrf}}),
 orderIncidentRules:(csrf:string,rule_ids:string[])=>call<{done:boolean}>('/api/v1/monitoring/incident-rules/order',undefined,{method:'PUT',body:JSON.stringify({rule_ids}),headers:{'X-CSRF-Token':csrf}}),
 retireIncidentRule:(id:string,csrf:string)=>call<{done:boolean}>('/api/v1/monitoring/incident-rules/'+encodeURIComponent(id)+'/retire',undefined,{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 infraTree:(site:string,problems:boolean)=>call<InfraTree>('/api/v1/infra/tree?'+new URLSearchParams({...(site?{site}:{}),problems:String(problems)}),'InfraTree'),
 infraCard:(id:string)=>call<InfraCard>('/api/v1/infra/objects/'+encodeURIComponent(id),'InfraCard'),
 infraCreate:(csrf:string,o:{kind:InfraKind;name:string;site_id:string;parent_id?:string;height_u?:number;model?:string})=>call<InfraObject>('/api/v1/infra/objects','InfraObject',{method:'POST',body:JSON.stringify(o),headers:{'X-CSRF-Token':csrf}}),
 infraPatch:(id:string,csrf:string,p:{revision:string;name?:string;model?:string;height_u?:number;retired?:boolean})=>call<InfraObject>('/api/v1/infra/objects/'+encodeURIComponent(id),'InfraObject',{method:'PATCH',body:JSON.stringify(p),headers:{'X-CSRF-Token':csrf}}),
 infraPlace:(rack:string,csrf:string,p:{item_kind:'host'|'object';item_id:string;unit_from:number;unit_to:number})=>call<unknown>('/api/v1/infra/objects/'+encodeURIComponent(rack)+'/placements','Placement',{method:'POST',body:JSON.stringify(p),headers:{'X-CSRF-Token':csrf}}),
 infraUnplace:(id:string,csrf:string)=>call<{done:boolean}>('/api/v1/infra/placements/'+encodeURIComponent(id)+'/remove',undefined,{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 infraImport:(csrf:string,csv:string)=>call<InfraImportResult>('/api/v1/infra/import','InfraImportResult',{method:'POST',body:JSON.stringify({csv}),headers:{'X-CSRF-Token':csrf}}),
 assetPlatform:(uid:string)=>call<AssetPlatform>('/api/v1/assets/'+encodeURIComponent(uid)+'/platform','AssetPlatform'),
 kubernetes:(instance:string)=>call<K8sView>('/api/v1/platforms/'+encodeURIComponent(instance)+'/kubernetes','KubernetesView'),
 platforms:()=>call<{items:PlatformInstance[]}>('/api/v1/platforms','PlatformInstancePage'),
 platformComposition:(id:string)=>call<PlatformComposition>('/api/v1/platforms/'+encodeURIComponent(id)+'/composition','PlatformComposition'),
 platformTake:(csrf:string,id:string,body:{refs?:string[];all?:boolean;fields?:Record<string,string>})=>call<PlatformTakeResult>('/api/v1/platforms/'+encodeURIComponent(id)+'/take','PlatformTakeResult',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 platformObjects:(id:string,f:{kind?:string;q?:string;unmatched?:boolean;removed?:boolean;offset?:number})=>call<{items:PlatformObjectView[];total:number}>('/api/v1/platforms/'+encodeURIComponent(id)+'/objects?limit=200'+(f.kind?'&kind='+f.kind:'')+(f.q?'&q='+encodeURIComponent(f.q):'')+(f.unmatched?'&unmatched=true':'')+(f.removed?'&removed=true':'')+(f.offset?'&offset='+f.offset:''),'PlatformObjectPage'),
 rsmComposition:(uid:string,q:string,env:string,problems:boolean)=>{const p=new URLSearchParams();if(q)p.set('q',q);if(env)p.set('env',env);if(problems)p.set('problems','true');const s=p.toString();return call<RSMComposition>('/api/v1/rsm/systems/'+encodeURIComponent(uid)+'/composition'+(s?'?'+s:''),'RSMComposition')},
 rsmSystem:(uid:string)=>call<RSMSystemDetail>('/api/v1/rsm/systems/'+encodeURIComponent(uid),'RSMSystemDetail'),
 rsmPatchSystem:(uid:string,csrf:string,body:{revision:string;direction_uid?:string;business_owner?:string;maintenance_window?:string;it_subject_id?:string;on_call?:string;backup_subject_id?:string})=>call<RSMSystem>('/api/v1/rsm/systems/'+encodeURIComponent(uid),'RSMSystem',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 rsmRetireDirection:(uid:string,csrf:string)=>call<{direction_uid:string}>('/api/v1/rsm/directions/'+encodeURIComponent(uid)+'/retire',undefined,{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}).catch(e=>{throw e instanceof ApiError&&e.status===409?new UserError('В направлении есть системы. Сначала выберите им другое направление или снимите его.'):e}),
 rsmCreateDirection:(csrf:string,name:string)=>call<RSMDirection>('/api/v1/rsm/directions','RSMDirectionCreated',{method:'POST',body:JSON.stringify({name}),headers:{'X-CSRF-Token':csrf}}),
 rsmCreateEnvironment:(uid:string,csrf:string,body:{kind:RSMEnvKind;name:string})=>call<RSMEnvironment>('/api/v1/rsm/systems/'+encodeURIComponent(uid)+'/environments','RSMEnvironment',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 rsmCreateComponent:(env:string,csrf:string,body:{name:string;critical:boolean;baseline?:Record<string,unknown>})=>call<RSMComponent>('/api/v1/rsm/environments/'+encodeURIComponent(env)+'/components','RSMComponent',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 rsmComponent:(id:string,offset:number)=>call<RSMComponentDetail>('/api/v1/rsm/components/'+encodeURIComponent(id)+'?limit=100&offset='+offset,'RSMComponentDetail'),
 rsmBind:(id:string,csrf:string,asset_uids:string[],excluded_uids:string[]=[])=>call<{bound:number;existing:number;missing:number}>('/api/v1/rsm/components/'+encodeURIComponent(id)+'/bindings','RSMBindResult',{method:'POST',body:JSON.stringify({asset_uids,excluded_uids}),headers:{'X-CSRF-Token':csrf}}),
 rsmUnbind:(id:string,csrf:string)=>call<{binding_id:string}>('/api/v1/rsm/bindings/'+encodeURIComponent(id)+'/unbind','RSMDone',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 rsmPrimary:(id:string,csrf:string)=>call<RSMBinding>('/api/v1/rsm/bindings/'+encodeURIComponent(id)+'/primary','RSMBinding',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 rsmCreateRule:(id:string,csrf:string,body:{kind:string;pattern:string;mode:string})=>call<RSMRule>('/api/v1/rsm/components/'+encodeURIComponent(id)+'/rules','RSMRule',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 rsmRetireRule:(id:string,csrf:string)=>call<{rule_id:string}>('/api/v1/rsm/rules/'+encodeURIComponent(id)+'/retire','RSMRuleRetired',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 rsmApplyRules:(csrf:string)=>call<{assets:number;bound:number;proposed:number;conflicts:number}>('/api/v1/rsm/rules/apply','RSMRuleRunResult',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf},signal:AbortSignal.timeout(600000)}),
 rsmProposals:()=>call<{items:RSMProposal[]}>('/api/v1/rsm/proposals','RSMProposalList'),
 rsmConfirm:(id:string,csrf:string)=>call<RSMBinding>('/api/v1/rsm/proposals/'+encodeURIComponent(id)+'/confirm','RSMBinding',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 rsmReject:(id:string,csrf:string)=>call<{binding_id:string}>('/api/v1/rsm/proposals/'+encodeURIComponent(id)+'/reject','RSMDone',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 rsmUnassigned:(cursor:string|null)=>call<RSMUnassignedPage>('/api/v1/rsm/unassigned?limit=100'+(cursor?'&cursor='+encodeURIComponent(cursor):''),'RSMUnassignedPage'),
 assetRSM:(uid:string)=>call<AssetRSM>('/api/v1/assets/'+encodeURIComponent(uid)+'/rsm','RSMAssetRSM'),
 rsmRecompute:(csrf:string)=>call<{hosts:number;nodes:number;skipped:boolean}>('/api/v1/rsm/recompute','RSMStateResult',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf},signal:AbortSignal.timeout(300000)}),
 rsmImport:(csrf:string,text:string,dry:boolean)=>call<RSMImportResult>('/api/v1/rsm/import.csv?dry_run='+dry,'RSMImportResult',{method:'POST',body:text,headers:{'X-CSRF-Token':csrf,'Content-Type':'text/csv; charset=utf-8'},signal:AbortSignal.timeout(300000)}),
 services:(cursor:string|null=null)=>call<ServicePage>('/api/v1/services?limit=50'+(cursor?'&cursor='+encodeURIComponent(cursor):''),'ServicePage'),
 service:(uid:string)=>call<ServiceDetail>('/api/v1/services/'+encodeURIComponent(uid),'ServiceDetail'),
 createService:(csrf:string,body:{name:string;description?:string;criticality?:string})=>call<ServiceDetail>('/api/v1/services','ServiceDetail',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 patchService:(uid:string,csrf:string,body:{revision:string;name?:string;description?:string;criticality?:string;retire?:boolean})=>call<ServiceDetail>('/api/v1/services/'+encodeURIComponent(uid),'ServiceDetail',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 createRelation:(csrf:string,body:{relation_type:string;from:CIEnd;to:CIEnd;note?:string;to_component_id?:string;impact?:Impact;reserve_group?:string;reserve_min?:number})=>call<Relation>('/api/v1/relations','Relation',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 patchDependency:(id:string,csrf:string,body:{impact:Impact;reserve_group?:string;reserve_min?:number})=>call<Relation>('/api/v1/relations/'+encodeURIComponent(id),'Relation',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 retireRelation:(id:string,csrf:string)=>call<Relation>('/api/v1/relations/'+encodeURIComponent(id),'Relation',{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 enableWebhooks:(csrf:string)=>call<WebhookList>('/api/v1/webhooks/enable','WebhookList',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 directorySettings:()=>call<DirectorySettingsView>('/api/v1/directory-sync/settings','DirectorySettingsView'),
 saveDirectorySettings:(csrf:string,body:{revision:string;settings:DirectoryWebSettings;password?:string})=>call<DirectorySettingsView>('/api/v1/directory-sync/settings','DirectorySettingsView',{method:'PUT',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 deleteDirectorySettings:(csrf:string,revision:string)=>call<void>('/api/v1/directory-sync/settings?revision='+encodeURIComponent(revision),undefined,{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 testDirectory:(csrf:string,body:{revision:string;settings:DirectoryWebSettings;password?:string})=>call<DirectoryTestResult>('/api/v1/directory-sync/test','DirectoryTestResult',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf},signal:AbortSignal.timeout(120000)}),
 winrmTrust:()=>call<WinRMTrust>('/api/v1/discovery/winrm-ca','WinRMTrust'),
 setWinrmTrust:(csrf:string,revision:string,ca_pem:string|null)=>call<WinRMTrust>('/api/v1/discovery/winrm-ca','WinRMTrust',{method:'PUT',body:JSON.stringify({revision,ca_pem}),headers:{'X-CSRF-Token':csrf}}),
 collectCredentials:()=>call<{items:CollectCredential[];secrets_available:boolean}>('/api/v1/discovery/credentials','CollectCredentialPage'),
 createCollectCredential:(csrf:string,body:{name:string;kind:CollectKind;username:string;secret:CollectSecret;purpose?:'collect'|'install';scope?:CredentialScope})=>call<CollectCredential>('/api/v1/discovery/credentials','CollectCredential',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 patchCollectCredential:(id:string,csrf:string,body:{revision:string;active?:boolean;username?:string;name?:string;secret?:CollectSecret})=>call<CollectCredential>('/api/v1/discovery/credentials/'+encodeURIComponent(id),'CollectCredential',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 remoteTargets:()=>call<{items:RemoteTarget[]}>('/api/v1/discovery/targets','RemoteTargetPage'),
 createRemoteTarget:(csrf:string,body:{collector_id:string;network_id?:string;address:string;kind:CollectKind;port?:number;credential_id:string;host_key_sha256?:string;tls_ca_pem?:string;tls_server_name?:string;tls_trust?:'first_use'|'domain_ca';winrm_transport?:'https'|'http_kerberos'|'wmi';interval_seconds?:number;replace_target_ids?:string[]})=>call<RemoteTarget>('/api/v1/discovery/targets','RemoteTarget',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 platformSources:()=>call<PlatformSourceList>('/api/v1/platform-sources','PlatformSourceList'),
 cloudAccount:(id:string)=>call<CloudAccount>('/api/v1/cloud-accounts/'+encodeURIComponent(id),'CloudAccount'),
 createCloudAccount:(csrf:string,body:CloudAccountInput)=>call<CloudAccount>('/api/v1/cloud-accounts','CloudAccount',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 patchCloudAccount:(csrf:string,id:string,body:{revision:string;name?:string;credential_id?:string;scopes?:string[];interval_seconds?:number;active?:boolean})=>call<CloudAccount>('/api/v1/cloud-accounts/'+encodeURIComponent(id),'CloudAccount',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 collectCloudNow:(csrf:string,id:string)=>call<CloudAccount>('/api/v1/cloud-accounts/'+encodeURIComponent(id)+'/collect','CloudAccount',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 checkCloud:(csrf:string,body:CloudAccountInput)=>call<CloudCheck>('/api/v1/cloud-accounts/check','CloudCheck',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 deleteRemoteTarget:(id:string,csrf:string,revision:string)=>call<{target_id:string;address:string;auto_excluded:number}>('/api/v1/discovery/targets/'+encodeURIComponent(id)+'?revision='+encodeURIComponent(revision),undefined,{method:'DELETE',headers:{'X-CSRF-Token':csrf}}), // 16.12
 collectTargetNow:(id:string,csrf:string)=>call<RemoteTarget>('/api/v1/discovery/targets/'+encodeURIComponent(id)+'/collect','RemoteTarget',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 patchRemoteTarget:(id:string,csrf:string,body:DiscoveryComponents['schemas']['RemoteTargetPatch'])=>call<RemoteTarget>('/api/v1/discovery/targets/'+encodeURIComponent(id),'RemoteTarget',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 discoveryNetworks:()=>call<DiscoveryNetworkPage>('/api/v1/discovery/networks','DiscoveryNetworkPage'),
 createDiscoveryNetwork:(csrf:string,body:{site_id:string;collector_id:string;name:string;cidr:string;probes:DiscoveryProbe[];schedule_minutes:number|null})=>call<DiscoveryNetwork>('/api/v1/discovery/networks','DiscoveryNetwork',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 patchDiscoveryNetwork:(id:string,csrf:string,body:{revision:string;name?:string;probes?:DiscoveryProbe[];schedule_minutes?:number;active?:boolean;auto_collect?:boolean;cidr?:string})=>call<DiscoveryNetwork>('/api/v1/discovery/networks/'+encodeURIComponent(id),'DiscoveryNetwork',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 startDiscovery:(id:string,csrf:string)=>call<{run_id:string;state:'queued'}>('/api/v1/discovery/networks/'+encodeURIComponent(id)+'/runs','DiscoveryRunStarted',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 discoveryRuns:(id:string)=>call<{items:DiscoveryRun[]}>('/api/v1/discovery/networks/'+encodeURIComponent(id)+'/runs','DiscoveryRunPage'),
 discoveryHosts:(id:string)=>call<{items:DiscoveryHost[]}>('/api/v1/discovery/networks/'+encodeURIComponent(id)+'/hosts','DiscoveryHostPage'),
 deleteDiscoveryNetwork:(id:string,csrf:string)=>call<{deleted:boolean}>('/api/v1/discovery/networks/'+encodeURIComponent(id),undefined,{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 cancelDiscovery:(id:string,run:string,csrf:string)=>call<{run_id:string;state:string}>('/api/v1/discovery/networks/'+encodeURIComponent(id)+'/runs/'+encodeURIComponent(run)+'/cancel',undefined,{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 discoveryEvents:(id:string)=>call<{items:DiscoveryHostEvent[]}>('/api/v1/discovery/networks/'+encodeURIComponent(id)+'/events','DiscoveryHostEventList'),
 mail:()=>call<MailView>('/api/v1/mail','MailView'),
 saveMailServer:(csrf:string,body:MailServerUpdate)=>call<MailView>('/api/v1/mail/server','MailView',{method:'PUT',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 loginMethods:()=>call<LoginMethods>('/api/v1/auth/methods','LoginMethods'),
 license:()=>call<LicenseUsage>('/api/v1/license','LicenseUsage'),
 putLicense:(csrf:string,file:string)=>call<LicenseUsage>('/api/v1/license','LicenseUsage',{method:'PUT',body:file,headers:{'X-CSRF-Token':csrf}}),
 sso:()=>call<SSOView>('/api/v1/sso','SSOView'),
 saveSso:(csrf:string,body:{revision:string;enabled:boolean;settings:SSOSettings})=>call<SSOView>('/api/v1/sso','SSOView',{method:'PUT',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 ssoMetadata:(csrf:string,body:{url:string}|{xml:string})=>call<SSOServer>('/api/v1/sso/metadata','SSOServer',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 testSso:(csrf:string)=>call<{url:string}>('/api/v1/sso/test','SSOTest',{method:'POST',headers:{'X-CSRF-Token':csrf}}),
 testMailServer:(csrf:string,body:MailServerUpdate)=>call<MailTestResult>('/api/v1/mail/server/test','MailTestResult',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 saveMailRule:(csrf:string,body:MailRule)=>call<MailView>('/api/v1/mail/rules','MailView',{method:'PUT',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 deleteMailRule:(csrf:string,id:string)=>call<MailView>('/api/v1/mail/rules/'+encodeURIComponent(id),'MailView',{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 previewMail:(csrf:string,body:MailRule)=>call<MailPreview>('/api/v1/mail/rules/preview','MailPreview',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 testMailRule:(csrf:string,body:MailRule)=>call<MailTestResult>('/api/v1/mail/rules/test','MailTestResult',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 findSubjects:(q:string)=>call<SubjectPage>('/api/v1/subjects?limit=50'+(q?'&q='+encodeURIComponent(q):''),'SubjectPage'),
 webhooks:()=>call<WebhookList>('/api/v1/webhooks','WebhookList'),
 createWebhook:(csrf:string,body:{url:string;event_types:WebhookEventType[]})=>call<WebhookCreated>('/api/v1/webhooks','WebhookCreated',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 patchWebhook:(id:string,csrf:string,body:{revision:string;active?:boolean})=>call<WebhookSubscription>('/api/v1/webhooks/'+encodeURIComponent(id),'WebhookSubscription',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 webhookDeliveries:(id:string,state:''|'pending'|'delivered'|'dead')=>call<WebhookDeliveryPage>('/api/v1/webhooks/'+encodeURIComponent(id)+'/deliveries'+(state?'?state='+state:''),'WebhookDeliveryPage'),
 retryWebhook:(id:string,event:string,csrf:string)=>call<void>('/api/v1/webhooks/'+encodeURIComponent(id)+'/deliveries/'+encodeURIComponent(event)+'/retry',undefined,{method:'POST',headers:{'X-CSRF-Token':csrf}}),
 sourcesScreen:(f:{q?:string;kind?:string;link?:string;site?:string;sort?:string;order?:string;offset?:number})=>call<SourceScreenPage>('/api/v1/sources/screen?'+new URLSearchParams(Object.entries(f).filter(([,v])=>v!==undefined&&v!=='').map(([k,v])=>[k,String(v)])).toString(),'RSMSourceScreenPage'), // 16.12 макет 45
 credentialStats:()=>call<{items:CredentialStat[]}>('/api/v1/sources/credentials/stats','RSMCredentialStatPage'), // 16.12 макет 48
 deleteCollectCredential:(id:string,csrf:string,revision:string)=>call<{credential_id:string;name:string}>('/api/v1/discovery/credentials/'+encodeURIComponent(id)+'?revision='+encodeURIComponent(revision),undefined,{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 targetLabels:()=>call<{items:TargetLabel[]}>('/api/v1/sources/targets/labels','RSMTargetLabelPage'), // 16.12 макет 47
 sourceSummary:(id:string)=>call<SourceSummary>('/api/v1/sources/'+encodeURIComponent(id)+'/summary','RSMSourceSummary'),
 directoryPeople:(f:{q?:string;ou?:string;state?:string;offset?:number})=>call<DirectoryPeoplePage>('/api/v1/directory/people?'+new URLSearchParams(Object.entries(f).filter(([,v])=>v!==undefined&&v!=='').map(([k,v])=>[k,String(v)])).toString(),'DirectoryPeoplePage'),
 addDirectoryPeople:(csrf:string,body:{external_ids:string[];team_id?:string;login_role?:LoginRole})=>call<DirectoryPeopleAdded>('/api/v1/directory/people/add','DirectoryPeopleAdded',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 directorySync:()=>call<DirectorySyncStatus>('/api/v1/directory-sync','DirectorySyncStatus'),
 runDirectorySync:(csrf:string,mode:'full'|'auto')=>call<SyncRun>('/api/v1/directory-sync/run','SyncRun',{method:'POST',body:JSON.stringify({mode}),headers:{'X-CSRF-Token':csrf},signal:AbortSignal.timeout(300000)}),
 importCSV:(csrf:string,text:string,dry:boolean)=>call<CSVImportResult>('/api/v1/assets/import.csv?dry_run='+dry,'CSVImportResult',{method:'POST',body:text,headers:{'X-CSRF-Token':csrf,'Content-Type':'text/csv; charset=utf-8'},signal:AbortSignal.timeout(300000)}),
 subjects:(kind:''|'person'|'team'='',inactive=false)=>call<SubjectPage>('/api/v1/subjects?limit=200'+(kind?'&kind='+kind:'')+(inactive?'&include_inactive=true':''),'SubjectPage'),
 createSubject:(csrf:string,body:{kind:'person'|'team';name:string;contact:string;username?:string})=>call<SubjectResult>('/api/v1/subjects','SubjectResult',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 patchSubject:(id:string,csrf:string,body:{revision:string;name?:string;contact?:string;username?:string;deactivate?:boolean;reactivate?:boolean})=>call<SubjectResult>('/api/v1/subjects/'+encodeURIComponent(id),'SubjectResult',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 centerAdmins:()=>call<{items:CenterAdmin[]}>('/api/v1/center-admins','CenterAdminPage'), // 16.12, макет 56
 createCenterAdmin:(csrf:string,body:{username:string;name:string})=>call<CenterAdminResult>('/api/v1/center-admins','CenterAdminResult',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 patchCenterAdmin:(id:string,csrf:string,body:{revision:string;enabled:boolean;admin?:boolean})=>call<CenterAdminResult>('/api/v1/center-admins/'+encodeURIComponent(id),'CenterAdminResult',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 resetCenterAdmin:(id:string,csrf:string)=>call<CenterAdminResult>('/api/v1/center-admins/'+encodeURIComponent(id)+'/password-reset','CenterAdminResult',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 deleteCenterAdmin:(id:string,revision:string,csrf:string)=>call<CenterAdminResult>('/api/v1/center-admins/'+encodeURIComponent(id)+'?revision='+encodeURIComponent(revision),'CenterAdminResult',{method:'DELETE',headers:{'X-CSRF-Token':csrf}}), // №195
 endCenterAdminSessions:(id:string,csrf:string)=>call<CenterAdminResult>('/api/v1/center-admins/'+encodeURIComponent(id)+'/sessions-end','CenterAdminResult',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 subjectLogin:(id:string)=>call<SubjectLoginDetail>('/api/v1/subjects/'+encodeURIComponent(id)+'/login','SubjectLoginDetail'),
 createSubjectLogin:(id:string,csrf:string,body:{kind:'directory'|'local';role:LoginRole;username?:string})=>call<SubjectLoginDetail>('/api/v1/subjects/'+encodeURIComponent(id)+'/login','SubjectLoginDetail',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 patchSubjectLogin:(id:string,csrf:string,body:{revision:string;role:LoginRole;enabled:boolean})=>call<SubjectLoginDetail>('/api/v1/subjects/'+encodeURIComponent(id)+'/login','SubjectLoginDetail',{method:'PATCH',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 resetSubjectPassword:(id:string,csrf:string)=>call<SubjectLoginDetail>('/api/v1/subjects/'+encodeURIComponent(id)+'/login/password-reset','SubjectLoginDetail',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 endSubjectSessions:(id:string,csrf:string)=>call<SubjectLoginDetail>('/api/v1/subjects/'+encodeURIComponent(id)+'/login/sessions-end','SubjectLoginDetail',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}),
 member:(team:string,person:string,csrf:string,add:boolean)=>call<Subject>('/api/v1/subjects/'+encodeURIComponent(team)+'/members/'+encodeURIComponent(person),'Subject',{method:add?'PUT':'DELETE',headers:{'X-CSRF-Token':csrf}}),
 assignments:(uid:string)=>call<AssetAssignments>('/api/v1/assets/'+encodeURIComponent(uid)+'/assignments','AssetAssignments'),
 assign:(uid:string,csrf:string,body:{role:RoleName;subject_id:string|null;note?:string;expected_version:string})=>call<AssetAssignments>('/api/v1/assets/'+encodeURIComponent(uid)+'/assignments','AssetAssignments',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 hostMainUser:(uid:string)=>call<HostMainUser>('/api/v1/hosts/'+encodeURIComponent(uid)+'/main-user','RSMHostMainUser'),
 pinHostMainUser:(csrf:string,uid:string,subject:string)=>call<HostMainUser>('/api/v1/hosts/'+encodeURIComponent(uid)+'/main-user','RSMHostMainUser',{method:'PUT',body:JSON.stringify({subject_id:subject}),headers:{'X-CSRF-Token':csrf}}),
 unpinHostMainUser:(csrf:string,uid:string)=>call<HostMainUser>('/api/v1/hosts/'+encodeURIComponent(uid)+'/main-user','RSMHostMainUser',{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 hosts:(f:HostQuery)=>{const q=new URLSearchParams(Object.entries(f).filter(([,v])=>v!==undefined&&v!=='').map(([k,v])=>[k,String(v)]));return call<HostRegistryPage>('/api/v1/hosts?'+q.toString(),'RSMHostRegistryPage')},
 hostFacets:(field:string,f:HostQuery)=>{const q=new URLSearchParams(Object.entries(f).filter(([k,v])=>v!==undefined&&v!==''&&!['sort','dir','offset','limit'].includes(k)).map(([k,v])=>[k,String(v)]));q.set('field',field);return call<{field:string;items:{value:string;label:string;count:number}[]}>('/api/v1/hosts/facets?'+q.toString(),'RSMHostFacets')},
 hostCoverage:(f:HostQuery,gap:string,offset:number)=>{const q=new URLSearchParams(Object.entries(f).filter(([k,v])=>v!==undefined&&v!==''&&!['sort','dir','offset','limit'].includes(k)).map(([k,v])=>[k,String(v)]));if(gap)q.set('gap',gap);if(offset)q.set('offset',String(offset));return call<HostCoverage>('/api/v1/hosts/coverage?'+q.toString(),'RSMHostCoverage')},
 hostSupport:(q:string,state:string,offset:number)=>{const p=new URLSearchParams();if(q)p.set('q',q);if(state)p.set('state',state);if(offset)p.set('offset',String(offset));return call<HostSupport>('/api/v1/hosts/support?'+p.toString(),'RSMHostSupport')},
 hostProfile:(uid:string,section:string)=>call<HostProfileRows>('/api/v1/assets/'+encodeURIComponent(uid)+'/profile/'+encodeURIComponent(section),'RSMHostProfileRows',{maxBytes:25165824,signal:AbortSignal.timeout(45000)}),
 hostCompare:(uid:string,from:string)=>call<HostCompare>('/api/v1/assets/'+encodeURIComponent(uid)+'/compare?from='+from,'RSMHostCompare'),
 hostsTree:(by:'site'|'owner'|'system'|'os')=>call<HostTree>('/api/v1/hosts/tree?by='+by,'RSMHostTree'),
 hostsCSVURL:(f:HostQuery)=>{const q=new URLSearchParams(Object.entries(f).filter(([k,v])=>v!==undefined&&v!==''&&k!=='offset'&&k!=='limit').map(([k,v])=>[k,String(v)]));return '/api/v1/hosts.csv?'+q.toString()},
 hostsAssign:(csrf:string,body:{asset_uids?:string[];filter?:Record<string,string>;role:RoleName;subject_id:string})=>call<HostBulkResult>('/api/v1/hosts/assign','RSMHostBulkResult',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 hostsCollect:(csrf:string,body:{asset_uids?:string[];filter?:Record<string,string>})=>call<HostBulkResult>('/api/v1/hosts/collect','RSMHostBulkResult',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 bulkAssign:(csrf:string,body:{role:RoleName;subject_id:string;note?:string;items:{asset_uid:string;expected_version:string}[]})=>call<BulkAssignResult>('/api/v1/assignments/bulk','BulkAssignResult',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 orgOverview:()=>call<OrgOverview>('/api/v1/org/overview','OrgOverview'),
 worklist:(scope:string,cursor:string|null=null)=>call<WorklistPage>('/api/v1/worklist?limit=100&scope='+encodeURIComponent(scope)+(cursor?'&cursor='+encodeURIComponent(cursor):''),'WorklistPage'),
 search:(q:string,filters:{os?:string;class?:string;site?:string;freshness?:string},cursor:string|null)=>call<SearchPage>('/api/v1/search?limit=20&q='+encodeURIComponent(q)+(filters.os?'&os='+encodeURIComponent(filters.os):'')+(filters.class?'&class='+encodeURIComponent(filters.class):'')+(filters.site?'&site='+encodeURIComponent(filters.site):'')+(filters.freshness?'&freshness='+encodeURIComponent(filters.freshness):'')+(cursor?'&cursor='+encodeURIComponent(cursor):''),'SearchPage'),
 topology:()=>call<Topology>('/api/v1/topology','Topology'),
 reportTemplates:()=>call<{items:ReportTemplate[]}>('/api/v1/reports/templates','ReportTemplateList'),
 saveReport:(csrf:string,id:string,body:{revision?:string;name:string;blocks:ReportBlock[]})=>call<ReportTemplate>('/api/v1/reports/templates'+(id?'/'+encodeURIComponent(id):''),'ReportTemplate',{method:id?'PUT':'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 deleteReport:(csrf:string,t:ReportTemplate)=>call<unknown>('/api/v1/reports/templates/'+encodeURIComponent(t.template_id)+'?revision='+t.revision,undefined,{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 reportForm:(csrf:string,t:ReportTemplate,file:File|null)=>call<ReportTemplate>('/api/v1/reports/templates/'+encodeURIComponent(t.template_id)+'/form?revision='+t.revision+(file?'&name='+encodeURIComponent(file.name.slice(-128)):''),'ReportTemplate',{method:file?'PUT':'DELETE',body:file??undefined,headers:{'X-CSRF-Token':csrf,...(file?{'Content-Type':'application/octet-stream'}:{})},signal:AbortSignal.timeout(120000)}),
 // файл отчёта: Word, Excel или заполненная форма; missing — метки формы, для которых нет блока
 reportFile:async(csrf:string,body:{format:'docx'|'xlsx'|'form';template_id?:string;personal:boolean;title:string;values?:Record<string,string>;blocks:ReportFileBlock[]}):Promise<{file:Blob;missing:string[]}>=>{
  let r:Response;try{r=await fetch('/api/v1/reports/files',{method:'POST',credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(120000),headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body)})}catch{throw new ApiError(0,'NETWORK_ERROR')}
  if(!r.ok){const e=await r.json().catch(()=>null) as {code?:string;request_id?:string}|null;throw new ApiError(r.status,e?.code??(r.status===413?'REPORT_TOO_LARGE':'REQUEST_FAILED'),e?.request_id)}
  return {file:await r.blob(),missing:JSON.parse(decodeURIComponent(r.headers.get('X-Report-Missing')??'[]')) as string[]}},
 networkMap:()=>call<NetworkMap>('/api/v1/topology/map','NetworkMap'),
 // C58.10 (макет 24): «Связать» узел без связей с портом коммутатора / «Отвязать»
 setL2Link:(csrf:string,body:{asset_uid?:string;ip?:string;target_id:string;port:string})=>call<L2Link>('/api/v1/topology/l2-links','L2Link',{method:'POST',body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}}),
 deleteL2Link:(csrf:string,id:string)=>call<void>('/api/v1/topology/l2-links/'+encodeURIComponent(id),undefined,{method:'DELETE',headers:{'X-CSRF-Token':csrf}}),
 saveNetworkMap:(csrf:string,revision:string,document:MapDocument)=>call<NetworkMap>('/api/v1/topology/map','NetworkMap',{method:'PUT',body:JSON.stringify({revision,document}),headers:{'X-CSRF-Token':csrf}}),
 remoteInstalls:()=>call<{items:RemoteInstall[]}>('/api/v1/sources/remote-installs','RemoteInstallPage'), // 16.12: ставит центр
 startRemoteInstall:(csrf:string,b:RemoteInstallInput)=>call<{install_id:string;batch_id:string;state:'running'}>('/api/v1/sources/remote-installs',undefined,{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}),
 startRemoteBatch:(csrf:string,b:RemoteBatchInput)=>call<{batch_id:string;count:number;state:'running'}>('/api/v1/sources/remote-installs/batch','RemoteInstallBatch',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf}}), // макет 49: «Установить · N»
 checkRemoteInstall:(csrf:string,b:RemoteBatchInput)=>call<{items:RemoteCheck[]}>('/api/v1/sources/remote-installs/check','RemoteCheckPage',{method:'POST',body:JSON.stringify(b),headers:{'X-CSRF-Token':csrf},signal:AbortSignal.timeout(55000)}), // «Проверить доступ»: сервер отвечает за 45 с (№205)
 stopRemoteBatch:(csrf:string,batch:string)=>call<{batch_id:string;stopped:number}>(`/api/v1/sources/remote-installs/batches/${encodeURIComponent(batch)}/stop`,'RemoteBatchStopped',{method:'POST',body:'{}',headers:{'X-CSRF-Token':csrf}}), // макет 50: «Остановить»
 removeSource:(csrf:string,id:string)=>call<{source_id:string;source_kind:string;targets_deleted:number}>('/api/v1/sources/'+encodeURIComponent(id),undefined,{method:'DELETE',headers:{'X-CSRF-Token':csrf}}), // 16.12
 revokeSource:(csrf:string,id:string,reason:string)=>call<Source>('/api/v1/sources/'+encodeURIComponent(id)+'/revocations','Source',{method:'POST',body:JSON.stringify({reason_code:reason}),headers:{'X-CSRF-Token':csrf}}), // №131
 sources:(cursor:string|null=null)=>call<SourcePage>('/api/v1/sources?limit=50'+(cursor?'&cursor='+encodeURIComponent(cursor):''),'SourcePage')
};
export async function checkCompatibility(){
 try{
 const [manifest,contract,extension]=await Promise.all([fetch('/version.json',{cache:'no-store'}),fetch('/contracts/openapi.json',{cache:'no-store'}),fetch('/contracts/c09.openapi.json',{cache:'no-store'})]);
 if(!manifest.ok||!contract.ok||!extension.ok)throw new Error();
 const version=await manifest.json() as {version?:string;wire?:{major:number;minor:number};openapi_sha256?:string;c09_version?:string;c09_sha256?:string};
 async function digest(response:Response){const bytes=await response.arrayBuffer();if(bytes.byteLength>1048576)throw new Error();return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),n=>n.toString(16).padStart(2,'0')).join('')}
 if(version.wire?.major!==1||version.wire?.minor!==0||version.c09_version!=='1.0'||version.openapi_sha256!==await digest(contract)||version.c09_sha256!==await digest(extension))throw new Error();
 return version.version??'';
 }catch{throw new ApiError(0,'CONTRACT_MISMATCH')}
}

// C58 — площадки, сегменты, коллекторы, обнаруженные устройства, установка агента (contracts/c58-*.schema.json)
export type Site={site_id:string;name:string;fallback_subject_id:string;fallback_name:string;revision:string;collectors:number;agents:number;assets:number;networks:number;infra_objects:number;blockers:string[];code:string;address:string;organization:string;rooms:number;racks:number;systems:number;collectors_offline:number;offline_since:string|null;networks_waiting:number;networks_stale:number;state:'ok'|'warning'|'failure'|'unknown'};
// C58.11 (макет 25): качество данных площадки
export type QualityField={field:'system'|'accountable'|'site_segment'|'rack'|'criticality';total:number;filled:number};
export type SiteQuality={site_id:string;name:string;hosts:number;completeness:number|null;correctness:number|null;freshness:number|null;discrepancies:number;duplicates:number;fields:QualityField[]};
export type SegmentFill={network_id:string;name:string;cidr:string;capacity:number;used:number;free:number;unregistered:number};
export type SiteSystem={service_uid:string;name:string;criticality:'unknown'|'low'|'medium'|'high'|'critical';hosts:number;components:number;environments:string};
export type SiteEvent={occurred_at:string;actor:string;action:string;object_type:string;object_id:string;object_label:string};
export type C58Collector={collector_id:string;name:string;site_id:string;site_name:string;state:'pending'|'active'|'disabled';online:boolean;last_contact_at:string|null;address:string|null;platform:'linux'|'windows'|null;networks_reported_at:string|null;segments:number;devices:number;new_hosts:number;proposals:number;last_run_at:string|null;os_name:string|null;credentials:number;last_done_at:string|null;last_done_seconds:number|null};
export type Segment={network_id:string;site_id:string;site_name:string;collector_id:string;name:string;cidr:string;origin:'manual'|'reported';interface:string|null;active:boolean;probes:DiscoveryProbe[];schedule_minutes:number|null;reported_at:string|null;stale:boolean;present_hosts:number;missing_hosts:number;new_hosts:number;last_run_at:string|null;last_run_state:DiscoveryRun['state']|null;revision:string;created_at:string;credentials:string[];auto_collect:boolean};
export type SegmentProposal={proposal_id:string;collector_id:string;site_id:string;site_name:string;cidr:string;reason:'routed'|'too_wide'|'other_collector';via:string;state:'proposed'|'accepted'|'rejected';first_reported:string;last_reported:string;decided_by:string|null;decided_at:string|null;network_ids:string[];holder_collector_id:string|null;revision:string};
export type CollectorNetworks={collector_id:string;report_id:string;platform:'linux'|'windows';collected_at:string;received_at:string;interfaces:{name:string;mac:string;addresses:string[];up:boolean;kind:string}[];routes:{prefix:string;gateway:string;interface:string;metric:number}[];neighbors:{ip:string;mac:string;interface:string}[];ignored:{cidr:string;interface:string;via:string;reason:string}[]};
export type DeviceKind='windows'|'linux'|'network'|'web'|'unknown';
export type Device={network_id:string;network_name:string;cidr:string;site_id:string;site_name:string;collector_id:string;ip:string;mac:string|null;ptr_name:string|null;ports:number[];icmp:boolean;kind:DeviceKind;state:'present'|'missing';first_seen:string;last_seen:string;disposition:'new'|'taken'|'ignored';disposition_reason:string|null;disposition_by:string|null;disposition_at:string|null;take_state:'requested'|'observed'|null;asset_uid:string|null;systems:string[];bind_component_id:string|null;collect_targets:number;auto_state:AutoState|null;auto_kind:string|null;agent_silent_since?:string|null};
// C58.15: автосбор узла
export type AutoState='target'|'agent'|'platform'|'no_method'|'no_credential'|'credentials_failed'|'platform_no_credential';
export type DeviceRef={network_id:string;ip:string};
export type DeviceOutcome={network_id:string;ip:string;result:'done'|'skipped'|'failed';code?:string;target_id?:string;asset_uid?:string;install_id?:string};
export type DeviceQuery={group?:string;site?:string;collector?:string;network?:string;q?:string;kind?:DeviceKind|'';disposition?:Device['disposition']|'';state?:Device['state']|'';port?:number;in_registry?:'true'|'false'|'';bound?:'true'|'false'|'';auto?:'problem'|AutoState|'';seen_from?:string;sort?:string;order?:'asc'|'desc';offset?:number;limit?:number};
export type ScanResult={run_id:string;network_id:string;network_name:string;collector_id:string;cidr:string;range_from:string;range_to:string;addresses:number;state:'queued'};
export type SiteSchedule={site_id:string;site_name:string;schedule_minutes:number|null;at_minute:number|null;active:boolean;segments:number;changed_by:string|null;changed_at:string|null;last_run_at:string|null;revision:string};
export type RunRow=DiscoveryRun&{network_name:string;cidr:string;site_id:string;site_name:string;collector_id:string;range_from:string|null;range_to:string|null;started_at:string|null;probes:DiscoveryProbe[];progress_done:number|null;progress_found:number|null;progress_new:number|null;collect:boolean;collect_credential:string|null;collect_credential_id:string|null;collected:number|null;collected_ok:number|null;collected_kinds:string[]};
export type CertAddress={ip:string;port:number;ptr_name:string|null;asset_uid:string|null;systems:string[];site_name:string;last_seen:string};
export type Certificate=CertAddress&{sha256:string;subject:string;names:string[];issuer:string;self_signed:boolean;not_before:string;not_after:string;key:string;sig_hash:string;first_seen:string;collector_name:string;addresses:number};
export type CertCounters={all:number;expired:number;expiring:number;self_signed:number;no_system:number};
export type CertQuery={view?:string;q?:string;until?:string;site?:string;issuer?:string;port?:number;sort?:string;order?:'asc'|'desc';offset?:number;limit?:number};
export type RemoteInstall={install_id:string;component:'agent'|'collector';site_id:string;site_name:string;collector_source_id:string|null;address:string;kind:'ssh'|'winrm'|'smb';port:number;username:string;register_url:string;state:'running'|'done'|'failed';step:string|null;problem:string|null;source_id:string|null;requested_by:string;requested_at:string;finished_at:string|null;batch_id:string;started_at:string|null;host:string|null;first_collect_at:string|null};
export type RemoteInstallInput={component:'agent'|'collector';site_id:string;collector_source_id?:string;address:string;method:'ssh'|'winrm'|'smb';port?:number;username?:string;password?:string;private_key?:string;passphrase?:string;credential_id?:string;allow_domain_controller?:boolean;register_url:string};
export type RemoteBatchInput=Omit<RemoteInstallInput,'address'>&{addresses:string[]};
export type RemoteCheck={address:string;ok:boolean;step:string;problem:string;domain_controller:boolean};
export type Install={install_id:string;collector_id:string;network_id:string;network_name:string;site_id:string;site_name:string;ip:string;kind:'ssh'|'winrm';port:number;credential_id:string;credential_name:string;state:'queued'|'running'|'done'|'failed'|'cancelled';step:string|null;problem:string|null;agent_source_id:string|null;requested_by:string;requested_at:string;finished_at:string|null};
const qs=(o:Record<string,string|number|undefined|null>)=>{const q=new URLSearchParams();for(const [k,v] of Object.entries(o))if(v!==undefined&&v!==null&&v!=='')q.set(k,String(v));const s=q.toString();return s?'?'+s:''};
const send=(csrf:string,method:string,body:unknown):RequestInit=>({method,body:JSON.stringify(body),headers:{'X-CSRF-Token':csrf}});
export const c58={
 sites:(q:{q?:string;has?:string;state?:string;fallback?:string;sort?:string;order?:string}={})=>call<{items:Site[];total:number}>('/api/v1/sites'+qs({...q,limit:500}),'SiteList'),
 createSite:(csrf:string,name:string,fallback:string,extra:{code?:string;address?:string}={})=>call<Site>('/api/v1/sites','Site',send(csrf,'POST',{name,fallback_subject_id:fallback,...extra})),
 siteSystems:(id:string,q:{q?:string;offset?:number;limit?:number}={})=>call<{items:SiteSystem[];total:number}>('/api/v1/sites/'+encodeURIComponent(id)+'/systems'+qs({...q,limit:q.limit??100}),'SiteSystemPage'),
 sitesQuality:()=>call<{items:SiteQuality[]}>('/api/v1/sites/quality','SiteQualityList'),
 siteQuality:(id:string)=>call<{site:SiteQuality;segments:SegmentFill[]}>('/api/v1/sites/'+encodeURIComponent(id)+'/quality','SiteQualityDetail'),
 siteHistory:(id:string,q:{offset?:number;limit?:number}={})=>call<{items:SiteEvent[];total:number}>('/api/v1/sites/'+encodeURIComponent(id)+'/history'+qs({...q,limit:q.limit??100}),'SiteHistoryPage'),
 patchSite:(csrf:string,id:string,revision:string,patch:{name?:string;fallback_subject_id?:string;code?:string;address?:string})=>call<Site>('/api/v1/sites/'+encodeURIComponent(id),'Site',send(csrf,'PATCH',{revision,...patch})),
 deleteSite:(csrf:string,id:string,revision:string)=>call<{done:boolean}>('/api/v1/sites/'+encodeURIComponent(id)+'/delete',undefined,send(csrf,'POST',{revision})),
 collectors:(q:{site?:string;q?:string;online?:string;sort?:string}={})=>call<{items:C58Collector[];total:number}>('/api/v1/collectors'+qs({...q,limit:500}),'CollectorPage'),
 collectorNetworks:(id:string)=>call<CollectorNetworks>('/api/v1/collectors/'+encodeURIComponent(id)+'/networks','CollectorNetworks'),
 segments:(q:{site?:string;collector?:string;state?:string;credential?:string;q?:string;sort?:string}={})=>call<{items:Segment[];total:number}>('/api/v1/segments'+qs({...q,limit:500}),'SegmentPage'),
 proposals:(q:{site?:string;collector?:string;state?:string}={})=>call<{items:SegmentProposal[];total:number}>('/api/v1/segments/proposals'+qs({...q,limit:500}),'ProposalPage'),
 acceptProposal:(csrf:string,id:string,revision:string,cidrs?:string[])=>call<{network_ids:string[]}>('/api/v1/segments/proposals/'+encodeURIComponent(id)+'/accept','AcceptResult',send(csrf,'POST',{revision,...(cidrs?.length?{cidrs}:{})})),
 rejectProposal:(csrf:string,id:string,revision:string)=>call<{done:boolean}>('/api/v1/segments/proposals/'+encodeURIComponent(id)+'/reject',undefined,send(csrf,'POST',{revision})),
 devices:(q:DeviceQuery)=>call<{items:Device[];total:number}>('/api/v1/discovery/devices'+qs({...q,limit:q.limit??100}),'DevicePage'),
 deviceAction:(csrf:string,action:'take'|'bind'|'collect'|'ignore'|'unignore'|'install',items:DeviceRef[],extra:{reason?:string;component_id?:string;kind?:string;credential_id?:string;fields?:Record<string,string>}={})=>call<{items:DeviceOutcome[];done:number}>('/api/v1/discovery/devices/'+action,'DeviceActionResult',send(csrf,'POST',{items,...extra})),
 scan:(csrf:string,target:string,collector?:string,collect?:{credential_id?:string})=>call<ScanResult>('/api/v1/discovery/scan','ScanResult',send(csrf,'POST',{target,...(collector?{collector_id:collector}:{}),...(collect?{collect:true,...(collect.credential_id?{credential_id:collect.credential_id}:{})}:{})})),
 scanAll:(csrf:string,scope:{site_id?:string;collector_id?:string}={})=>call<{segments:number;queued:number;busy:number;run_ids:string[]}>('/api/v1/discovery/scan-all','ScanAllResult',send(csrf,'POST',scope)),
 siteSchedules:(site?:string)=>call<{items:SiteSchedule[]}>('/api/v1/discovery/site-schedules'+qs({site}),'SiteScheduleList'),
 setSiteSchedule:(csrf:string,site:string,revision:string,minutes:number|null,at?:number|null)=>call<SiteSchedule>('/api/v1/discovery/site-schedules/'+encodeURIComponent(site),'SiteSchedule',send(csrf,'PUT',{revision,schedule_minutes:minutes,...(at!=null&&minutes?{at_minute:at}:{})})),
 runs:(q:{site?:string;collector?:string;network?:string;state?:string;limit?:number}={})=>call<{items:RunRow[];total:number}>('/api/v1/discovery/runs'+qs({...q,limit:q.limit??20}),'RunPage'),
 setCredentialScope:(csrf:string,id:string,revision:string,scope:CredentialScope)=>call<CollectCredential>('/api/v1/discovery/credentials/'+encodeURIComponent(id)+'/scope','CollectCredential',send(csrf,'PUT',{revision,...scope})),
 certificates:(q:CertQuery)=>call<{items:Certificate[];total:number;counters:CertCounters}>('/api/v1/discovery/certificates'+qs({...q,limit:q.limit??100}),'CertificatePage'),
 certificate:(sha:string)=>call<Certificate&{where:CertAddress[]}>('/api/v1/discovery/certificates/'+encodeURIComponent(sha),'CertificateDetail'),
 installs:(q:{site?:string;state?:string;limit?:number}={})=>call<{items:Install[];total:number}>('/api/v1/discovery/installs'+qs({...q,limit:q.limit??50}),'InstallPage'),
};
