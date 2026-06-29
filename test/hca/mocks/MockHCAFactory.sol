// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import { Ownable } from "@openzeppelin/contracts/access/Ownable.sol";
import { INexus } from "nexus/interfaces/INexus.sol";
import { NexusProxy } from "nexus/utils/NexusProxy.sol";
import { CREATE3 } from "solady/utils/CREATE3.sol";

import { IHCAFactory } from "src/hca/interfaces/IHCAFactory.sol";
import { IHCAInitDataParser } from "src/hca/interfaces/IHCAInitDataParser.sol";

/// @title MockHCAFactory
/// @notice Test-only stand-in for the production HCA factory, which lives in ens-contracts-v2 (not
/// in this repo — this module only owns the HCA account implementation and HCAModule). It
/// reproduces the factory's CREATE3 deterministic-proxy deployment so the HCA account can be
/// exercised end-to-end here without depending on ens-contracts-v2.
/// @dev Deliberately kept under `test/` rather than `src/`: it is a test double, not a shipped
/// contract. It mirrors the deployment semantics the integration tests assert (deterministic
/// address, idempotent creation, value forwarding) but is not the canonical factory.
contract MockHCAFactory is Ownable, IHCAFactory {
    /// @notice Thrown when forwarding ETH to an already-deployed account fails.
    error EthTransferFailed();

    /// @notice The HCA implementation new proxies delegate to.
    address internal _implementation;
    /// @notice The parser that resolves an account owner from raw init data.
    IHCAInitDataParser internal _initDataGenerator;
    /// @notice Maps each deployed HCA proxy to its owner.
    mapping(address hca => address owner) internal _hcaOwners;

    constructor(
        address implementation_,
        IHCAInitDataParser initDataGenerator_,
        address owner_
    )
        Ownable(owner_)
    {
        _implementation = implementation_;
        _initDataGenerator = initDataGenerator_;
    }

    function setImplementation(
        address implementation_,
        IHCAInitDataParser initDataGenerator_
    )
        external
        onlyOwner
    {
        _implementation = implementation_;
        _initDataGenerator = initDataGenerator_;
    }

    /// @notice Deploys a new HCA proxy for the init data's owner, or forwards ETH if it exists.
    /// @dev The proxy address is derived solely from the owner (CREATE3 salt), so a second call for
    /// the same owner is idempotent and forwards any attached ETH to the existing account.
    function createAccount(bytes calldata initData) external payable returns (address payable hca) {
        address hcaOwner_ = getOwnerFromHCAInitdata(initData);
        bytes32 salt = _salt(hcaOwner_);
        hca = payable(CREATE3.predictDeterministicAddress(salt));
        if (hca.code.length == 0) {
            CREATE3.deployDeterministic(
                msg.value,
                abi.encodePacked(
                    type(NexusProxy).creationCode,
                    abi.encode(_implementation, abi.encodeCall(INexus.initializeAccount, initData))
                ),
                salt
            );
            _hcaOwners[hca] = hcaOwner_;
        } else {
            (bool success,) = hca.call{ value: msg.value }("");
            require(success, EthTransferFailed());
        }
    }

    function computeAccountAddress(address owner_) external view returns (address) {
        return CREATE3.predictDeterministicAddress(_salt(owner_));
    }

    function getImplementation() external view returns (address) {
        return _implementation;
    }

    function getAccountOwner(address hca) external view returns (address) {
        return _hcaOwners[hca];
    }

    function getOwnerFromHCAInitdata(bytes calldata initData) public view returns (address) {
        return _initDataGenerator.getOwnerFromInitData(initData);
    }

    /// @dev Salt is the owner address, matching the production factory's derivation.
    function _salt(address owner_) internal pure returns (bytes32) {
        return bytes32(bytes20(owner_));
    }
}
