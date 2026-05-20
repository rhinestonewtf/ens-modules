// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.25;

import { IHCAInitDataParser } from "@ensdomains/contracts-v2/src/hca/interfaces/IHCAInitDataParser.sol";
import { ECDSA } from "solady/utils/ECDSA.sol";

import { OwnableValidator } from "./base/OwnableValidator.sol";

/// @title HCA Root Session Module
/// @notice ERC-7579 validator module that separates canonical HCA ownership from executable
///         owner/session keys.
/// @dev The root owner is the identity that external protocols can recognize for an account.
///      Additional owners are execution authorities only and must be authorized by the root owner.
contract HCARootSessionModule is IHCAInitDataParser, OwnableValidator {
    ////////////////////////////////////////////////////////////////////////
    // Types
    ////////////////////////////////////////////////////////////////////////

    /// @notice Account bootstrap configuration.
    /// @param rootOwner The canonical owner for the account.
    /// @param threshold The signature threshold used for execution validation.
    /// @param owners The initial executable owners for the account.
    /// @param deadline The expiry timestamp for the root authorization signature.
    /// @param signature The root owner authorization for non-root-only bootstrap configs.
    struct BootstrapConfig {
        address rootOwner;
        uint256 threshold;
        Owner[] owners;
        uint48 deadline;
        bytes signature;
    }

    ////////////////////////////////////////////////////////////////////////
    // Constants
    ////////////////////////////////////////////////////////////////////////

    /// @notice Type hash for root-authorized account bootstrap.
    bytes32 public constant BOOTSTRAP_AUTHORIZATION_TYPEHASH =
        bytes32(uint256(0x0a2fb5fc22bd19342f835512362edc0df0eefef025963edeeb75deffb0e66115));

    /// @notice Type hash for root-authorized executable owner config changes.
    bytes32 public constant CONFIG_AUTHORIZATION_TYPEHASH =
        bytes32(uint256(0x8ff89ab8cf9f5a4bfa233d9188c470962bc14176c40d594653d4226ef850d9c8));

    ////////////////////////////////////////////////////////////////////////
    // Storage
    ////////////////////////////////////////////////////////////////////////

    /// @notice Canonical owner for each initialized account.
    mapping(address account => address rootOwner) public rootOwnerOf;

    /// @notice Per-account nonces consumed by root-owner authorizations.
    mapping(address account => uint256 nonce) public authorizationNonces;

    ////////////////////////////////////////////////////////////////////////
    // Errors
    ////////////////////////////////////////////////////////////////////////

    /// @notice Thrown when the root owner is the zero address.
    error RootOwnerCannotBeZero();

    /// @notice Thrown when an account has not configured a root owner.
    /// @param account The account without a root owner.
    error RootOwnerNotSet(address account);

    /// @notice Thrown when the root owner is not an executable owner.
    /// @param rootOwner The missing root owner.
    error RootOwnerMustBeConfigured(address rootOwner);

    /// @notice Thrown when the root owner is not permanent.
    /// @param rootOwner The root owner with a non-permanent expiration.
    error RootOwnerMustBePermanent(address rootOwner);

    /// @notice Thrown when a non-root execution owner is configured as permanent.
    /// @param sessionOwner The non-root owner configured without an expiration.
    error SessionOwnerMustExpire(address sessionOwner);

    /// @notice Thrown when owner addresses are duplicated within a configuration.
    /// @param owner The duplicated owner address.
    error OwnerAddressDuplicated(address owner);

    /// @notice Thrown when a config change tries to add an already-configured owner.
    /// @param owner The already-configured owner.
    error OwnerAlreadyConfigured(address owner);

    /// @notice Thrown when a direct config mutation is attempted without root authorization.
    error RootAuthorizationRequired();

    /// @notice Thrown when a root authorization has expired.
    /// @param deadline The signature deadline.
    /// @param currentTime The current block timestamp.
    error AuthorizationExpired(uint48 deadline, uint256 currentTime);

    /// @notice Thrown when a root authorization signature is invalid.
    /// @param recovered The recovered signer.
    /// @param expected The expected root owner signer.
    error InvalidRootAuthorization(address recovered, address expected);

    ////////////////////////////////////////////////////////////////////////
    // Implementation
    ////////////////////////////////////////////////////////////////////////

    /// @inheritdoc IHCAInitDataParser
    function getOwnerFromInitData(bytes calldata initData) external pure returns (address hcaOwner) {
        BootstrapConfig memory config = abi.decode(initData, (BootstrapConfig));
        hcaOwner = config.rootOwner;
    }

    /// @notice Initializes root identity and executable owner configuration for the account.
    /// @dev Root-only bootstrap does not require a signature. Any bootstrap that grants
    ///      executable authority beyond the root owner must be authorized by the root owner.
    /// @param data ABI-encoded `BootstrapConfig`.
    function onInstall(bytes calldata data) external virtual override moduleIsNotInitialized ensureValidConfig {
        BootstrapConfig memory config = abi.decode(data, (BootstrapConfig));
        address account = msg.sender;
        address rootOwner = config.rootOwner;

        _requireValidOwnerConfiguration(rootOwner, config.owners);
        if (_requiresBootstrapAuthorization(config)) {
            uint256 nonce = authorizationNonces[account];
            bytes32 digest = _hashBootstrap(account, rootOwner, config.threshold, config.owners, nonce, config.deadline);
            _checkRootAuthorization(rootOwner, digest, config.deadline, config.signature);
            authorizationNonces[account] = nonce + 1;
        }

        rootOwnerOf[account] = rootOwner;
        _onInstall(config.threshold, config.owners);
    }

    /// @notice Clears root identity and validator config during module uninstall.
    /// @param data Uninstall data forwarded to the base validator.
    function onUninstall(bytes calldata data) external virtual override {
        data;
        address account = msg.sender;
        _onUninstall();
        delete rootOwnerOf[account];
        delete authorizationNonces[account];
    }

    /// @notice Disables unauthenticated executable owner config updates.
    function updateConfig(uint256, Owner[] calldata, address[] calldata) public virtual override {
        revert RootAuthorizationRequired();
    }

    /// @notice Disables unauthenticated owner expiration updates.
    function updateOwnerExpiration(address, uint48) public virtual override {
        revert RootAuthorizationRequired();
    }

    /// @notice Updates executable owner config using a root-owner authorization.
    /// @dev The account itself must call this function during execution. The root signature binds
    ///      the exact config mutation, nonce, deadline, chain, and module.
    /// @param newThreshold The new signature threshold after the mutation.
    /// @param ownersToAdd Executable owners to add.
    /// @param ownersToRemove Executable owners to remove.
    /// @param deadline The root authorization expiry timestamp.
    /// @param signature The root owner authorization signature.
    function updateConfigWithRootAuthorization(
        uint256 newThreshold,
        Owner[] calldata ownersToAdd,
        address[] calldata ownersToRemove,
        uint48 deadline,
        bytes calldata signature
    )
        external
        moduleIsInitialized
        ensureValidConfig
    {
        address account = msg.sender;
        address rootOwner = rootOwnerOf[account];
        if (rootOwner == address(0)) revert RootOwnerNotSet(account);

        _requireValidOwnerAdditions(account, rootOwner, ownersToAdd, ownersToRemove);

        uint256 nonce = authorizationNonces[account];
        bytes32 digest = _hashConfig(account, rootOwner, newThreshold, ownersToAdd, ownersToRemove, nonce, deadline);
        _checkRootAuthorization(rootOwner, digest, deadline, signature);
        authorizationNonces[account] = nonce + 1;

        _updateConfig(newThreshold, ownersToAdd, ownersToRemove);
        _requireCanonicalRootOwner(account, rootOwner);
    }

    /// @notice Computes the digest the root owner signs to authorize bootstrap.
    /// @param account The account being initialized.
    /// @param rootOwner The canonical root owner.
    /// @param threshold The initial execution threshold.
    /// @param owners The initial executable owners.
    /// @param nonce The account authorization nonce.
    /// @param deadline The authorization deadline.
    /// @return digest The EIP-191 digest to sign.
    function hashBootstrapAuthorization(
        address account,
        address rootOwner,
        uint256 threshold,
        Owner[] memory owners,
        uint256 nonce,
        uint48 deadline
    )
        public
        view
        returns (bytes32 digest)
    {
        digest = ECDSA.toEthSignedMessageHash(
            keccak256(
                abi.encode(
                    BOOTSTRAP_AUTHORIZATION_TYPEHASH,
                    account,
                    rootOwner,
                    threshold,
                    keccak256(abi.encode(owners)),
                    nonce,
                    deadline,
                    block.chainid,
                    address(this)
                )
            )
        );
    }

    /// @notice Computes the digest the root owner signs to authorize executable owner changes.
    /// @param account The account whose config is changing.
    /// @param rootOwner The canonical root owner.
    /// @param threshold The new execution threshold.
    /// @param ownersToAdd Executable owners to add.
    /// @param ownersToRemove Executable owners to remove.
    /// @param nonce The account authorization nonce.
    /// @param deadline The authorization deadline.
    /// @return digest The EIP-191 digest to sign.
    function hashConfigAuthorization(
        address account,
        address rootOwner,
        uint256 threshold,
        Owner[] calldata ownersToAdd,
        address[] calldata ownersToRemove,
        uint256 nonce,
        uint48 deadline
    )
        public
        view
        returns (bytes32 digest)
    {
        digest = ECDSA.toEthSignedMessageHash(
            keccak256(
                abi.encode(
                    CONFIG_AUTHORIZATION_TYPEHASH,
                    account,
                    rootOwner,
                    threshold,
                    keccak256(abi.encode(ownersToAdd)),
                    keccak256(abi.encode(ownersToRemove)),
                    nonce,
                    deadline,
                    block.chainid,
                    address(this)
                )
            )
        );
    }

    /// @inheritdoc OwnableValidator
    function name() external pure virtual override returns (string memory) {
        return "HCARootSessionModule";
    }

    ////////////////////////////////////////////////////////////////////////
    // Internal Functions
    ////////////////////////////////////////////////////////////////////////

    /// @dev Computes the bootstrap authorization digest.
    function _hashBootstrap(
        address account,
        address rootOwner,
        uint256 threshold,
        Owner[] memory ownerConfig,
        uint256 nonce,
        uint48 deadline
    )
        internal
        view
        returns (bytes32 digest)
    {
        digest = hashBootstrapAuthorization(account, rootOwner, threshold, ownerConfig, nonce, deadline);
    }

    /// @dev Computes the config authorization digest.
    function _hashConfig(
        address account,
        address rootOwner,
        uint256 threshold,
        Owner[] calldata ownersToAdd,
        address[] calldata ownersToRemove,
        uint256 nonce,
        uint48 deadline
    )
        internal
        view
        returns (bytes32 digest)
    {
        digest = hashConfigAuthorization(account, rootOwner, threshold, ownersToAdd, ownersToRemove, nonce, deadline);
    }

    /// @dev Returns whether bootstrap grants executable authority beyond a root-only config.
    function _requiresBootstrapAuthorization(BootstrapConfig memory config) internal pure returns (bool) {
        return config.threshold != 1 || config.owners.length != 1 || config.owners[0].addr != config.rootOwner
            || config.owners[0].expiration != type(uint48).max;
    }

    /// @dev Validates canonical root owner and owner-list invariants.
    function _requireValidOwnerConfiguration(address rootOwner, Owner[] memory ownerConfig) internal pure {
        if (rootOwner == address(0)) revert RootOwnerCannotBeZero();

        bool rootOwnerFound;
        for (uint256 i = 0; i < ownerConfig.length; i++) {
            address owner = ownerConfig[i].addr;
            for (uint256 j = i + 1; j < ownerConfig.length; j++) {
                if (owner == ownerConfig[j].addr) revert OwnerAddressDuplicated(owner);
            }

            if (owner == rootOwner) {
                rootOwnerFound = true;
                if (ownerConfig[i].expiration != type(uint48).max) {
                    revert RootOwnerMustBePermanent(rootOwner);
                }
            } else if (ownerConfig[i].expiration == type(uint48).max) {
                revert SessionOwnerMustExpire(owner);
            }
        }

        if (!rootOwnerFound) revert RootOwnerMustBeConfigured(rootOwner);
    }

    /// @dev Validates owners added during a root-authorized config mutation.
    function _requireValidOwnerAdditions(
        address account,
        address rootOwner,
        Owner[] calldata ownersToAdd,
        address[] calldata ownersToRemove
    )
        internal
        view
    {
        for (uint256 i = 0; i < ownersToAdd.length; i++) {
            address owner = ownersToAdd[i].addr;
            for (uint256 j = i + 1; j < ownersToAdd.length; j++) {
                if (owner == ownersToAdd[j].addr) revert OwnerAddressDuplicated(owner);
            }

            if (owner == rootOwner) {
                if (ownersToAdd[i].expiration != type(uint48).max) {
                    revert RootOwnerMustBePermanent(rootOwner);
                }
            } else if (ownersToAdd[i].expiration == type(uint48).max) {
                revert SessionOwnerMustExpire(owner);
            }

            if (isOwner(account, owner) && !_contains(ownersToRemove, owner)) {
                revert OwnerAlreadyConfigured(owner);
            }
        }
    }

    /// @dev Verifies the account still has exactly one permanent canonical root owner.
    function _requireCanonicalRootOwner(address account, address rootOwner) internal view {
        Owner[] memory ownerConfig = getOwners(account);
        _requireValidOwnerConfiguration(rootOwner, ownerConfig);
    }

    /// @dev Recovers and validates a root owner authorization.
    function _checkRootAuthorization(address root, bytes32 digest, uint48 deadline, bytes memory sig) internal view {
        if (deadline < block.timestamp) revert AuthorizationExpired(deadline, block.timestamp);
        address recovered = ECDSA.tryRecover(digest, sig);
        if (recovered != root) revert InvalidRootAuthorization(recovered, root);
    }

    /// @dev Returns whether an address array contains an account.
    function _contains(address[] calldata values, address account) internal pure returns (bool) {
        for (uint256 i = 0; i < values.length; i++) {
            if (values[i] == account) return true;
        }
        return false;
    }
}
