// Copyright (C) 2026 James Hickman
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

#ifndef GRPC_CLIENT_WRAPPER_H
#define GRPC_CLIENT_WRAPPER_H

#include <grpcpp/grpcpp.h>
#include <functional>
#include <memory>
#include <string>

#include "fileservice.grpc.pb.h"
#include "utils.h"  // For logging functions

namespace webdav {

struct AuthenticationContext {
    std::string user;
    std::vector<std::string> roles;
    std::string tenant;
    std::map<std::string, std::string> claims;
};

// Thin client wrapper over the canonical FileEngine FileService gRPC interface
// (file_engine_core/proto/fileservice.proto, package `fileengine_rpc`).
//
// The server is UID-based: there is no path->UID RPC. Path resolution is done
// in the bridge (PathResolver) by walking ListDirectory from the root.
class GRPCClientWrapper {
public:
    GRPCClientWrapper(const std::string& server_address);
    ~GRPCClientWrapper();

    // Directory operations
    fileengine_rpc::MakeDirectoryResponse makeDirectory(const fileengine_rpc::MakeDirectoryRequest& request);
    fileengine_rpc::RemoveDirectoryResponse removeDirectory(const fileengine_rpc::RemoveDirectoryRequest& request);
    fileengine_rpc::ListDirectoryResponse listDirectory(const fileengine_rpc::ListDirectoryRequest& request);
    fileengine_rpc::ListDirectoryWithDeletedResponse listDirectoryWithDeleted(const fileengine_rpc::ListDirectoryWithDeletedRequest& request);

    // File operations
    fileengine_rpc::TouchResponse touch(const fileengine_rpc::TouchRequest& request);
    fileengine_rpc::RemoveFileResponse removeFile(const fileengine_rpc::RemoveFileRequest& request);
    fileengine_rpc::UndeleteFileResponse undeleteFile(const fileengine_rpc::UndeleteFileRequest& request);
    fileengine_rpc::PutFileResponse putFile(const fileengine_rpc::PutFileRequest& request);
    fileengine_rpc::GetFileResponse getFile(const fileengine_rpc::GetFileRequest& request);

    // File information
    fileengine_rpc::StatResponse stat(const fileengine_rpc::StatRequest& request);
    fileengine_rpc::ExistsResponse exists(const fileengine_rpc::ExistsRequest& request);

    // File manipulation operations
    fileengine_rpc::RenameResponse rename(const fileengine_rpc::RenameRequest& request);
    fileengine_rpc::MoveResponse move(const fileengine_rpc::MoveRequest& request);
    fileengine_rpc::CopyResponse copy(const fileengine_rpc::CopyRequest& request);

    // Version operations
    fileengine_rpc::ListVersionsResponse listVersions(const fileengine_rpc::ListVersionsRequest& request);
    fileengine_rpc::GetVersionResponse getVersion(const fileengine_rpc::GetVersionRequest& request);
    fileengine_rpc::RestoreToVersionResponse restoreToVersion(const fileengine_rpc::RestoreToVersionRequest& request);
    fileengine_rpc::PurgeOldVersionsResponse purgeOldVersions(const fileengine_rpc::PurgeOldVersionsRequest& request);

    // Erasure (§5.4). eraseFile is the destructive act; the rest is the
    // attestation surface an auditor is shown.
    fileengine_rpc::EraseFileResponse eraseFile(const fileengine_rpc::EraseFileRequest& request);
    fileengine_rpc::GetErasureStatusResponse getErasureStatus(const fileengine_rpc::GetErasureStatusRequest& request);

    // Metadata operations
    fileengine_rpc::SetMetadataResponse setMetadata(const fileengine_rpc::SetMetadataRequest& request);
    fileengine_rpc::GetMetadataResponse getMetadata(const fileengine_rpc::GetMetadataRequest& request);
    fileengine_rpc::GetAllMetadataResponse getAllMetadata(const fileengine_rpc::GetAllMetadataRequest& request);
    fileengine_rpc::DeleteMetadataResponse deleteMetadata(const fileengine_rpc::DeleteMetadataRequest& request);

    // ACL operations
    fileengine_rpc::CheckPermissionResponse checkPermission(const fileengine_rpc::CheckPermissionRequest& request);
    fileengine_rpc::GetResourceAclsResponse getResourceAcls(const fileengine_rpc::GetResourceAclsRequest& request);
    fileengine_rpc::GrantPermissionResponse grantPermission(const fileengine_rpc::GrantPermissionRequest& request);
    fileengine_rpc::RevokePermissionResponse revokePermission(const fileengine_rpc::RevokePermissionRequest& request);

    fileengine_rpc::ListClaimsResponse listClaims(const fileengine_rpc::ListClaimsRequest& request);

    // Administrative operations
    fileengine_rpc::StorageUsageResponse getStorageUsage(const fileengine_rpc::StorageUsageRequest& request);

    // The tenant lifecycle state, for the login check (§3.4c). Read-only.
    fileengine_rpc::TenantStateResponse getTenantState(const fileengine_rpc::TenantStateRequest& request);
    fileengine_rpc::TenantStorageResponse getTenantStorage(const fileengine_rpc::TenantStorageRequest& request);

    // Streaming operations (memory-efficient for large files).
    struct DownloadResult { bool success; std::string error; };
    // Server-streaming download: invokes onChunk(data) for each chunk; onChunk
    // returns false to abort early (e.g. client disconnect / range satisfied).
    DownloadResult streamFileDownload(const fileengine_rpc::GetFileRequest& request,
                                      const std::function<bool(const std::string&)>& onChunk);
    // The same, plus `onMeta` — called ONCE with the first response frame,
    // before any data is handed to `onChunk`. It carries total_size and the
    // range the core actually served (ranged / range_start / range_length /
    // range_method), which is what a correct 206 needs. Returning false from it
    // cancels the stream before any byte is written (a 416, say).
    DownloadResult streamFileDownload(
        const fileengine_rpc::GetFileRequest& request,
        const std::function<bool(const std::string&)>& onChunk,
        const std::function<bool(const fileengine_rpc::GetFileResponse&)>& onMeta);
    // Client-streaming upload: nextChunk(out) fills the next body chunk and
    // returns false when the body is exhausted. uid/auth are sent on the first
    // message (server reads them only from there).
    //
    // `cancelled`, when given, is asked once the body stops: true means the
    // body FAILED (over its cap, shorter than declared, the client went away)
    // rather than ended, and the call is CANCELLED instead of half-closed, so
    // the core discards what it received. Half-closing a failed body is what
    // used to commit a truncated upload as the file's current version.
    fileengine_rpc::PutFileResponse streamFileUpload(const std::string& uid,
                                      const fileengine_rpc::AuthenticationContext& auth,
                                      const std::function<bool(std::string&)>& nextChunk,
                                      const std::function<bool()>& cancelled = nullptr);

    // Chunked, resumable uploads (PROPOSAL_chunked_uploads.md).
    fileengine_rpc::UploadSessionResponse createUpload(const fileengine_rpc::CreateUploadRequest& request);
    fileengine_rpc::UploadSessionResponse getUpload(const fileengine_rpc::GetUploadRequest& request);
    fileengine_rpc::CompleteUploadResponse completeUpload(const fileengine_rpc::CompleteUploadRequest& request);
    fileengine_rpc::AbortUploadResponse abortUpload(const fileengine_rpc::AbortUploadRequest& request);
    // One part, streamed: same contract as streamFileUpload.
    fileengine_rpc::UploadPartResponse uploadPart(const fileengine_rpc::AuthenticationContext& auth,
                                                  const std::string& upload_id, int32_t part_number,
                                                  const std::string& sha256,
                                                  const std::function<bool(std::string&)>& nextChunk,
                                                  const std::function<bool()>& cancelled = nullptr);

private:
    std::unique_ptr<fileengine_rpc::FileService::Stub> stub_;
    grpc::ChannelArguments channel_args_;
};

} // namespace webdav

#endif // GRPC_CLIENT_WRAPPER_H
