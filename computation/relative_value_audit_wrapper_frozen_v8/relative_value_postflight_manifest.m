function receipt=relative_value_postflight_manifest(varargin)
%RELATIVE_VALUE_POSTFLIGHT_MANIFEST Fail-closed provenance receipt.
%
% This postflight is deliberately outside the frozen scientific producer.
% It is executed in the same MATLAB process immediately after one endpoint
% or segment calculation.  It asserts the resolved scientific sources,
% snapshots every resolved dependency, and records the exact geometry and
% runtime.  Numerical acceptance is not decided here.

p=inputParser;
addParameter(p,'kind','',@(x)ischar(x)||isstring(x));
addParameter(p,'object','',@(x)ischar(x)||isstring(x));
addParameter(p,'index',NaN,@(x)isnumeric(x)&&isscalar(x));
addParameter(p,'number_of_pieces',NaN,@(x)isnumeric(x)&&isscalar(x));
addParameter(p,'outdir','',@(x)ischar(x)||isstring(x));
parse(p,varargin{:});
opt=p.Results;

kind=char(opt.kind);
object=char(opt.object);
index=double(opt.index);
nsub=double(opt.number_of_pieces);
outdir=char(opt.outdir);
assert(ismember(kind,{'endpoint','segment'}));
assert(ismember(object,{'separator','path','bottom','right','top','left'}));
assert(index==floor(index)&&nsub==floor(nsub)&&nsub>=1);
if strcmp(kind,'endpoint')
    assert(index>=0&&index<=nsub);
else
    assert(index>=1&&index<=nsub);
end
assert(exist(outdir,'dir')==7);

wrapper_root=fileparts(mfilename('fullpath'));
campaign_authority_root=fileparts(wrapper_root);
[~,authority_directory_name]=fileparts(campaign_authority_root);
job_root='/home/rendo/jobs/triangle-relative-reeb-interval-20260730';
producer_root=fullfile(campaign_authority_root, ...
    'relative_value_producer_frozen_v6');
v11_root=fullfile(campaign_authority_root,'v11_frozen_value_v4');
fixed_path=fullfile(campaign_authority_root, ...
    'fixed_mesh_top_n75_r180_frozen_v1.mat');
intlab_root=getenv('INTLAB_ROOT');
intlab_version_path=fullfile(intlab_root,'INTLAB_Version_12.m');
scientific_manifest_path=fullfile(campaign_authority_root,'manifests', ...
    'simplicity_scientific_frozen_v2.sha256');
intlab_manifest_path=fullfile(campaign_authority_root,'manifests', ...
    'intlab_v12_frozen_v3.sha256');
producer_manifest_path=fullfile(campaign_authority_root,'manifests', ...
    'relative_value_producer_frozen_v6.sha256');
v11_manifest_path=fullfile(campaign_authority_root,'manifests', ...
    'v11_frozen_value_v4.sha256');
assert(strcmp(wrapper_root,fullfile(campaign_authority_root, ...
        'relative_value_audit_wrapper_frozen_v8'))&& ...
    strcmp(authority_directory_name,'authority')&& ...
    exist(producer_root,'dir')==7&&exist(v11_root,'dir')==7&& ...
    exist(fixed_path,'file')==2&&exist(intlab_version_path,'file')==2&& ...
    strcmp(intlab_root,fullfile(job_root,'hpc','intlab_v12_frozen_v3'))&& ...
    strcmp(sha256_file(scientific_manifest_path), ...
        '21d16c3513f4cc4032d3611211de2123f1271aba732bc72f8833f7d3792e1183')&& ...
    strcmp(sha256_file(intlab_manifest_path), ...
        '3ca83d02deb8af5c5c9b31569180441494f5660916b1a21e7067da8965396b31')&& ...
    strcmp(sha256_file(producer_manifest_path), ...
        '941a0954f36de1eb15ed13a375f112930e3c64a2107ea51bbc7b16da192ec909')&& ...
    strcmp(sha256_file(v11_manifest_path), ...
        '554c65aae298bef0c3e0a4939cb9932ab246151f6ee614d8f01dffee1ec2cf03'));
assert(strcmp(strtrim(system_text('hostname')),'liulab-hpc2023'));

expected=expected_scientific_sources(producer_root,v11_root);
assert_expected_sources(expected);

endpoint_inputs=struct([]);
if strcmp(kind,'endpoint')
    artifact_path=fullfile(outdir,'endpoint.mat');
    text_path=fullfile(outdir,'endpoint.txt');
    dependency_path=fullfile(outdir,'dependency_manifest.txt');
    assert(exist(artifact_path,'file')==2&&exist(text_path,'file')==2&& ...
        exist(dependency_path,'file')==2);
    loaded=load(artifact_path,'endpoint');
    endpoint=loaded.endpoint;
    assert_endpoint_identity(endpoint,object,index,nsub);
    exact=relative_value_exact_geometry(object,index,nsub);
    assert_exact_endpoint(endpoint,exact);
    exact_dependencies=sources_from_manifest(endpoint.dependency_manifest);
    main_artifacts=artifact_records( ...
        {artifact_path;text_path;dependency_path});
else
    artifact_path=fullfile(outdir,'segment.mat');
    text_path=fullfile(outdir,'segment.txt');
    replay_path=fullfile(outdir,'replay_input.json');
    assert(exist(artifact_path,'file')==2&&exist(text_path,'file')==2&& ...
        exist(replay_path,'file')==2);
    loaded=load(artifact_path,'report');
    report=loaded.report;
    assert_segment_identity(report,object,index,nsub);
    exact0=relative_value_exact_geometry(object,index-1,nsub);
    exact1=relative_value_exact_geometry(object,index,nsub);
    assert_exact_segment(report,exact0,exact1);
    endpoint_inputs=freeze_segment_endpoint_inputs( ...
        outdir,report.endpoint0_cache_path,report.endpoint1_cache_path);
    endpoint0=load_endpoint(report.endpoint0_cache_path);
    endpoint1=load_endpoint(report.endpoint1_cache_path);
    assert_endpoint_identity(endpoint0,object,index-1,nsub);
    assert_endpoint_identity(endpoint1,object,index,nsub);
    exact_dependencies=merge_sources( ...
        sources_from_manifest(report.source_manifest), ...
        sources_from_manifest(endpoint0.dependency_manifest));
    exact_dependencies=merge_sources(exact_dependencies, ...
        sources_from_manifest(endpoint1.dependency_manifest));
    main_artifacts=artifact_records( ...
        {artifact_path;text_path;replay_path});
end

all_sources=merge_sources(expected,exact_dependencies);
assert_runtime_sources(all_sources);
snapshot_records=snapshot_sources(outdir,all_sources);
fixed_snapshot=fullfile(outdir,'fixed_mesh_snapshot.mat');
copy_checked(fixed_path,fixed_snapshot, ...
    '01cf650f8d73dd9849444d04f2e6d54953c2208e4390953536d6e18c47fcf1ea');
intlab_version_sha256=sha256_file(intlab_version_path);

receipt=struct();
receipt.schema='relative-value-runtime-manifest-v1';
receipt.completed=true;
receipt.scientific_authority=false;
receipt.kind=kind;
receipt.object=object;
receipt.index=index;
receipt.number_of_pieces=nsub;
if strcmp(kind,'endpoint')
    receipt.index_role='node';
    receipt.q_rational=exact.q_rational;
    receipt.point_rational=exact.point_rational;
    receipt.direction_rational=exact.direction_rational;
else
    receipt.index_role='piece';
    receipt.q0_rational=exact0.q_rational;
    receipt.q1_rational=exact1.q_rational;
    receipt.endpoint0_rational=exact0.point_rational;
    receipt.endpoint1_rational=exact1.point_rational;
    receipt.direction_rational=exact0.direction_rational;
end
receipt.hostname=strtrim(system_text('hostname'));
receipt.uname=system_text('uname -a');
receipt.matlab_version=version;
receipt.matlab_release=version('-release');
receipt.computer=computer;
receipt.matlab_pid=feature('getpid');
receipt.intlab_root=intlab_root;
receipt.intlab_version_path=intlab_version_path;
receipt.intlab_version_sha256=intlab_version_sha256;
receipt.scientific_manifest_path=scientific_manifest_path;
receipt.scientific_manifest_sha256=sha256_file( ...
    scientific_manifest_path);
receipt.intlab_manifest_path=intlab_manifest_path;
receipt.intlab_manifest_sha256=sha256_file(intlab_manifest_path);
receipt.producer_manifest_path=producer_manifest_path;
receipt.producer_manifest_sha256=sha256_file(producer_manifest_path);
receipt.v11_manifest_path=v11_manifest_path;
receipt.v11_manifest_sha256=sha256_file(v11_manifest_path);
receipt.fixed_mesh_path=fixed_path;
receipt.fixed_mesh_sha256=sha256_file(fixed_path);
receipt.fixed_mesh_snapshot_path=fixed_snapshot;
receipt.fixed_mesh_snapshot_sha256=sha256_file(fixed_snapshot);
receipt.wrapper_source_path=which(mfilename);
receipt.wrapper_source_sha256=sha256_file(which(mfilename));
receipt.main_artifacts=main_artifacts;
receipt.endpoint_inputs=endpoint_inputs;
receipt.resolved_sources=snapshot_records;
receipt.created_utc=char(datetime('now','TimeZone','UTC', ...
    'Format','yyyy-MM-dd''T''HH:mm:ss.SSSXXX'));

json_path=fullfile(outdir,'runtime_manifest.json');
text_path=fullfile(outdir,'audit_dependency_manifest.txt');
assert(exist(json_path,'file')~=2&&exist(text_path,'file')~=2);
write_json(json_path,receipt);
write_text_manifest(text_path,receipt);
end

function sources=expected_scientific_sources(producer_root,v11_root)
producer={ ...
    'relative_value_exact_geometry','relative_value_exact_geometry.m', ...
      'f42b6a64d9243df207076004df3fe799c2a8a480dce908d367af3c4bf70a52b4'; ...
    'relative_value_from_v11_residual','relative_value_from_v11_residual.m', ...
      '690ebb544e02314c53c454fe2c8c247c4a98551be165cd1ba3f10bcc4a45b6ca'; ...
    'run_relative_value_endpoint','run_relative_value_endpoint.m', ...
      '313c9810e2e7eba04af566231c7dd7963dca49b08733048603b9e17fe896f09e'; ...
    'run_relative_value_segment','run_relative_value_segment.m', ...
      '9a03420f99eea4077e269838121be800dc05870da515bc2ab0399ef4ba473ac5'};
v11={ ...
    'hpc_build_typeY_lambda41_endpoint_cache','hpc_build_typeY_lambda41_endpoint_cache.m', ...
      '03c70e2f951464266943fb50d313f72610ab35219fa7b96e70813dd56802cc58'; ...
    'hpc_build_typeY_lambda41_rational_endpoint_cache','hpc_build_typeY_lambda41_rational_endpoint_cache.m', ...
      'ec5236e8c4c1a1348d1a1f3dcf2e016ccba92d645ce6e65b5314518192f4e852'; ...
    'hpc_pilot_typeY_lambda41_endpoint_segment_patch','hpc_pilot_typeY_lambda41_endpoint_segment_patch.m', ...
      '81ce0349f28dfcc88193f64fb5253bfd161b551eb7ae256a3a06b57cce1b793f'; ...
    'typeY_endpoint_candidate_polynomial_enclosure','typeY_endpoint_candidate_polynomial_enclosure.m', ...
      'bd79baad9168252cfca64f042b4591e4cdfecbc35f8dfc2ff01ecfd7e51e6847'; ...
    'typeY_generalized_residual_angle_bound','typeY_generalized_residual_angle_bound.m', ...
      '537286658dd1ce446f8d0b78c838bdc71d5e2923078a2fad061f954f635bbdcc'; ...
    'typeY_interval_polynomial_bernstein_range','typeY_interval_polynomial_bernstein_range.m', ...
      'e701efd2896dfdbdfa75ac50b31f77ff973a54a3a42099cade774201fc4c9170'; ...
    'typeY_positive_polynomial_over_affine_upper','typeY_positive_polynomial_over_affine_upper.m', ...
      'b7154d2018e07f722e19cd21df31aae0e153572496992947aff90c6d18a3a799'; ...
    'typeY_intersect_endpoint_eigenvalue_bounds','typeY_intersect_endpoint_eigenvalue_bounds.m', ...
      '219e1e9025b2ab6959ca0c28abc1f375bfda9c54830a4be7900e4569081a9f99'; ...
    'typeY_validate_cr_rank_receipt','typeY_validate_cr_rank_receipt.m', ...
      '2e924e8aacc797d76003e15f45f26fe8a451ca452720715a15871eb3310a3c17'; ...
    'calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened','calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened.m', ...
      '663e1b7fabc6bce97eb4ef3f7b2f56f7e46dace7018e149aee9ca37c19ef631a'; ...
    'veigs','veigs.m', ...
      'ba2d5431e840c8e7ca21b6c3105bf3b52365cf08d63e97d65365ff47aa90ab7e'; ...
    'RT_Hdiv_sparse_candidate_dirichlet','RT_Hdiv_sparse_candidate_dirichlet.m', ...
      'cd6b4d63386f07c8728979d9592c61ba1f1e5e088e8432e5d0ad3a907bbb0c5d'; ...
    'RT_Hdiv_sparse_mismatch_squared_dirichlet','RT_Hdiv_sparse_mismatch_squared_dirichlet.m', ...
      '6fe1278a7d82fd19297d4fc0811aca7cf63ae9068ad552d57d084b448688c9f5'; ...
    'P3_reference_mass_inverse_dirichlet','P3_reference_mass_inverse_dirichlet.m', ...
      'f7d8e7e89e3ab6632b7ab2778e2455a677269add1485849053ba4687514560f3'; ...
    'typeY_affine_element_determinants','typeY_affine_element_determinants.m', ...
      'f537772c89d9f59b4e6acee775acdab6aa0933bf85c25aa5575ed8608054232b'};
sources=empty_sources();
for i=1:size(producer,1)
    sources(end+1)=source_record( ...
        producer{i,1},fullfile(producer_root,producer{i,2}),producer{i,3}); %#ok<AGROW>
end
for i=1:size(v11,1)
    sources(end+1)=source_record( ...
        v11{i,1},fullfile(v11_root,v11{i,2}),v11{i,3}); %#ok<AGROW>
end
end

function assert_expected_sources(sources)
for i=1:numel(sources)
    assert(exist(sources(i).path,'file')==2&& ...
        strcmp(which(sources(i).name),sources(i).path)&& ...
        strcmp(sha256_file(sources(i).path),sources(i).sha256), ...
        'A frozen scientific source does not resolve exactly: %s', ...
        sources(i).name);
end
end

function sources=sources_from_manifest(manifest)
assert(isstruct(manifest)&&isfield(manifest,'names')&& ...
    isfield(manifest,'paths')&&isfield(manifest,'sha256'));
assert(numel(manifest.names)==numel(manifest.paths)&& ...
    numel(manifest.names)==numel(manifest.sha256));
sources=repmat(struct('name','','path','','sha256',''), ...
    numel(manifest.names),1);
for i=1:numel(manifest.names)
    sources(i)=source_record( ...
        manifest.names{i},manifest.paths{i},manifest.sha256{i});
end
end

function result=merge_sources(first,second)
result=first;
for i=1:numel(second)
    same=find(strcmp({result.name},second(i).name));
    if isempty(same)
        result(end+1)=second(i); %#ok<AGROW>
    else
        assert(numel(same)==1&& ...
            strcmp(result(same).path,second(i).path)&& ...
            strcmp(result(same).sha256,second(i).sha256), ...
            'Conflicting dependency records for %s.',second(i).name);
    end
end
end

function assert_runtime_sources(sources)
for i=1:numel(sources)
    resolved=which(sources(i).name);
    assert(strcmp(resolved,sources(i).path)&& ...
        exist(resolved,'file')==2&& ...
        strcmp(sha256_file(resolved),sources(i).sha256), ...
        'Runtime dependency differs: %s',sources(i).name);
end
end

function records=snapshot_sources(outdir,sources)
snapshot_dir=fullfile(outdir,'resolved_source_snapshot');
assert(exist(snapshot_dir,'file')~=2&&exist(snapshot_dir,'dir')~=7);
mkdir(snapshot_dir);
records=repmat(struct( ...
    'name','','resolved_path','','resolved_sha256','', ...
    'snapshot_path','','snapshot_sha256',''),numel(sources),1);
for i=1:numel(sources)
    safe_name=regexprep(sources(i).name,'[^A-Za-z0-9_.-]','_');
    [~,~,extension]=fileparts(sources(i).path);
    destination=fullfile(snapshot_dir,sprintf('%03d_%s%s', ...
        i,safe_name,extension));
    copy_checked(sources(i).path,destination,sources(i).sha256);
    records(i)=struct( ...
        'name',sources(i).name, ...
        'resolved_path',sources(i).path, ...
        'resolved_sha256',sources(i).sha256, ...
        'snapshot_path',destination, ...
        'snapshot_sha256',sha256_file(destination));
end
end

function records=freeze_segment_endpoint_inputs(outdir,path0,path1)
records=repmat(struct( ...
    'role','','source_directory','','source_endpoint_mat','', ...
    'source_endpoint_mat_sha256','','frozen_endpoint_mat','', ...
    'frozen_endpoint_mat_sha256','','frozen_endpoint_text','', ...
    'frozen_endpoint_text_sha256','','frozen_dependency_manifest','', ...
    'frozen_dependency_manifest_sha256',''),2,1);
paths={path0;path1};
root=fullfile(outdir,'endpoint_inputs');
assert(exist(root,'file')~=2&&exist(root,'dir')~=7);
mkdir(root);
for i=1:2
    source_mat=paths{i};
    source_dir=fileparts(source_mat);
    source_text=fullfile(source_dir,'endpoint.txt');
    source_dependency=fullfile(source_dir,'dependency_manifest.txt');
    assert(exist(source_mat,'file')==2&&exist(source_text,'file')==2&& ...
        exist(source_dependency,'file')==2);
    destination_dir=fullfile(root,sprintf('endpoint%d',i-1));
    mkdir(destination_dir);
    destination_mat=fullfile(destination_dir,'endpoint.mat');
    destination_text=fullfile(destination_dir,'endpoint.txt');
    destination_dependency=fullfile(destination_dir,'dependency_manifest.txt');
    hardlink_checked(source_mat,destination_mat);
    hardlink_checked(source_text,destination_text);
    hardlink_checked(source_dependency,destination_dependency);
    records(i)=struct( ...
        'role',sprintf('endpoint%d',i-1), ...
        'source_directory',source_dir, ...
        'source_endpoint_mat',source_mat, ...
        'source_endpoint_mat_sha256',sha256_file(source_mat), ...
        'frozen_endpoint_mat',destination_mat, ...
        'frozen_endpoint_mat_sha256',sha256_file(destination_mat), ...
        'frozen_endpoint_text',destination_text, ...
        'frozen_endpoint_text_sha256',sha256_file(destination_text), ...
        'frozen_dependency_manifest',destination_dependency, ...
        'frozen_dependency_manifest_sha256', ...
            sha256_file(destination_dependency));
end
end

function endpoint=load_endpoint(path)
loaded=load(path,'endpoint');
assert(isfield(loaded,'endpoint'));
endpoint=loaded.endpoint;
end

function assert_endpoint_identity(endpoint,object,node,nsub)
assert(strcmp(endpoint.relative_object,object)&& ...
    endpoint.relative_node==node&& ...
    endpoint.relative_number_of_pieces==nsub);
end

function assert_exact_endpoint(endpoint,exact)
assert(strcmp(endpoint.relative_q_rational,exact.q_rational)&& ...
    isequal(endpoint.endpoint_rational,exact.point_rational)&& ...
    isequal(endpoint.relative_direction_rational,exact.direction_rational));
end

function assert_segment_identity(report,object,piece,nsub)
assert(strcmp(report.object,object)&&report.piece==piece&& ...
    report.number_of_pieces==nsub);
end

function assert_exact_segment(report,exact0,exact1)
assert(strcmp(report.q0_rational,exact0.q_rational)&& ...
    strcmp(report.q1_rational,exact1.q_rational)&& ...
    isequal(report.endpoint0_rational,exact0.point_rational)&& ...
    isequal(report.endpoint1_rational,exact1.point_rational)&& ...
    isequal(report.direction_rational,exact0.direction_rational)&& ...
    isequal(exact0.direction_rational,exact1.direction_rational));
end

function records=artifact_records(paths)
records=repmat(struct('path','','sha256',''),numel(paths),1);
for i=1:numel(paths)
    assert(exist(paths{i},'file')==2);
    records(i)=struct('path',paths{i},'sha256',sha256_file(paths{i}));
end
end

function sources=empty_sources()
sources=struct('name',{},'path',{},'sha256',{});
end

function record=source_record(name,path,digest)
record=struct('name',char(name),'path',char(path),'sha256',lower(char(digest)));
assert(~isempty(regexp(record.sha256,'^[0-9a-f]{64}$','once')));
end

function copy_checked(source,destination,expected)
assert(exist(source,'file')==2&&exist(destination,'file')~=2);
[ok,message]=copyfile(source,destination,'f');
assert(ok,'%s',message);
assert(strcmp(sha256_file(source),expected)&& ...
    strcmp(sha256_file(destination),expected));
fileattrib(destination,'-w','a');
end

function hardlink_checked(source,destination)
assert(exist(source,'file')==2&&exist(destination,'file')~=2);
command=sprintf('ln -- %s %s',shell_quote(source),shell_quote(destination));
[status,text]=system(command);
assert(status==0,'%s',text);
assert(strcmp(sha256_file(source),sha256_file(destination)));
fileattrib(destination,'-w','a');
end

function write_json(path,value)
assert(exist(path,'file')~=2);
fid=fopen(path,'w');
assert(fid>=0);
cleanup=onCleanup(@()fclose(fid));
fprintf(fid,'%s\n',jsonencode(value,'PrettyPrint',true));
end

function write_text_manifest(path,receipt)
assert(exist(path,'file')~=2);
fid=fopen(path,'w');
assert(fid>=0);
cleanup=onCleanup(@()fclose(fid));
fprintf(fid,'schema=%s\ncompleted=1\n',receipt.schema);
fprintf(fid,'kind=%s\nobject=%s\nindex=%d\nnumber_of_pieces=%d\n', ...
    receipt.kind,receipt.object,receipt.index,receipt.number_of_pieces);
fprintf(fid,'hostname=%s\nmatlab_version=%s\ncomputer=%s\n', ...
    receipt.hostname,receipt.matlab_version,receipt.computer);
fprintf(fid,'intlab_root=%s\nintlab_version_sha256=%s\n', ...
    receipt.intlab_root,receipt.intlab_version_sha256);
fprintf(fid,'scientific_manifest_path=%s\nscientific_manifest_sha256=%s\n', ...
    receipt.scientific_manifest_path,receipt.scientific_manifest_sha256);
fprintf(fid,'intlab_manifest_path=%s\nintlab_manifest_sha256=%s\n', ...
    receipt.intlab_manifest_path,receipt.intlab_manifest_sha256);
fprintf(fid,'producer_manifest_path=%s\nproducer_manifest_sha256=%s\n', ...
    receipt.producer_manifest_path,receipt.producer_manifest_sha256);
fprintf(fid,'v11_manifest_path=%s\nv11_manifest_sha256=%s\n', ...
    receipt.v11_manifest_path,receipt.v11_manifest_sha256);
fprintf(fid,'fixed_mesh_path=%s\nfixed_mesh_sha256=%s\n', ...
    receipt.fixed_mesh_path,receipt.fixed_mesh_sha256);
fprintf(fid,'wrapper_source_path=%s\nwrapper_source_sha256=%s\n', ...
    receipt.wrapper_source_path,receipt.wrapper_source_sha256);
for i=1:numel(receipt.resolved_sources)
    item=receipt.resolved_sources(i);
    fprintf(fid,'source=%s\t%s\t%s\t%s\t%s\n', ...
        item.name,item.resolved_path,item.resolved_sha256, ...
        item.snapshot_path,item.snapshot_sha256);
end
fprintf(fid,'SCIENTIFIC_AUTHORITY=0\nINDEPENDENT_REPLAY=0\n');
end

function digest=sha256_file(path)
assert(exist(path,'file')==2);
[status,text]=system(sprintf('sha256sum -- %s',shell_quote(path)));
assert(status==0);
parts=strsplit(strtrim(text));
digest=lower(parts{1});
assert(~isempty(regexp(digest,'^[0-9a-f]{64}$','once')));
end

function quoted=shell_quote(value)
quoted=['''',strrep(char(value),'''','''"''"'''),''''];
end

function text=system_text(command)
[status,text]=system(command);
assert(status==0);
text=strtrim(text);
end
