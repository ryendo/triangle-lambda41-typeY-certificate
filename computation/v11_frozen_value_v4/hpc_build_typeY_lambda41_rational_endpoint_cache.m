function endpoint=hpc_build_typeY_lambda41_rational_endpoint_cache( ...
    varargin)
%HPC_BUILD_TYPEY_LAMBDA41_RATIONAL_ENDPOINT_CACHE
% Exact-rational wrapper for one v9 endpoint cache.

p=inputParser;
addParameter(p,'fixed_mesh_file','',@(x)ischar(x)||isstring(x));
addParameter(p,'side','',@(x)ischar(x)||isstring(x));
addParameter(p,'node',NaN,@(x)isnumeric(x)&&isscalar(x));
addParameter(p,'number_of_pieces',NaN,@(x)isnumeric(x)&&isscalar(x));
addParameter(p,'outdir','',@(x)ischar(x)||isstring(x));
parse(p,varargin{:});
opt=p.Results;

exact=typeY_lambda41_rational_rectangle_endpoint( ...
    opt.side,opt.node,opt.number_of_pieces);
endpoint_name=sprintf('rational_%s_node_%02d_of_%02d', ...
    char(opt.side),opt.node,opt.number_of_pieces);
endpoint=hpc_build_typeY_lambda41_endpoint_cache( ...
    'fixed_mesh_file',char(opt.fixed_mesh_file), ...
    'endpoint_lower',I_inf(exact.point_interval), ...
    'endpoint_upper',I_sup(exact.point_interval), ...
    'endpoint_name',endpoint_name, ...
    'endpoint_s_rational',exact.point_rational{1}, ...
    'endpoint_t_rational',exact.point_rational{2}, ...
    'outdir',char(opt.outdir));
endpoint.rational_geometry_schema=exact.schema;
endpoint.rational_side=exact.side;
endpoint.rational_node=exact.node;
endpoint.rational_number_of_pieces=exact.number_of_pieces;
endpoint.geometry_helper_sha256=sha256_endpoint_wrapper(which( ...
    'typeY_lambda41_rational_rectangle_endpoint'));
endpoint.rational_wrapper_sha256=sha256_endpoint_wrapper( ...
    which(mfilename));
save(fullfile(char(opt.outdir),'endpoint.mat'),'endpoint','-v7');
fid=fopen(fullfile(char(opt.outdir),'endpoint.txt'),'a');
assert(fid>=0);
cleanup=onCleanup(@()fclose(fid)); %#ok<NASGU>
fprintf(fid,'rational_geometry_schema=%s\n', ...
    endpoint.rational_geometry_schema);
fprintf(fid,'rational_side=%s\nrational_node=%d\n', ...
    endpoint.rational_side,endpoint.rational_node);
fprintf(fid,'rational_number_of_pieces=%d\n', ...
    endpoint.rational_number_of_pieces);
fprintf(fid,'geometry_helper_sha256=%s\n', ...
    endpoint.geometry_helper_sha256);
fprintf(fid,'rational_wrapper_sha256=%s\n', ...
    endpoint.rational_wrapper_sha256);
end

function digest=sha256_endpoint_wrapper(path)
[status,text]=system(sprintf( ...
    'sha256sum -- %s',shell_quote_endpoint_wrapper(path)));
assert(status==0);
parts=strsplit(strtrim(text));
digest=lower(parts{1});
assert(~isempty(regexp(digest,'^[0-9a-f]{64}$','once')));
end

function quoted=shell_quote_endpoint_wrapper(value)
quoted=['''',strrep(char(value),'''','''"''"'''),''''];
end
