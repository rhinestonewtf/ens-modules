// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/// @title IOwnableValidator
/// @notice Minimal view interface for querying ownership on the OwnableValidator-based default
/// validator from the HCA account, without depending on the concrete module implementation.
interface IOwnableValidator {
    /// @notice True if `owner` exists in the owner set of `account`, regardless of expiration.
    function isOwner(address account, address owner) external view returns (bool);

    /// @notice True if `owner` exists in the owner set of `account` AND has not expired.
    function isValidOwner(address account, address owner) external view returns (bool);
}
