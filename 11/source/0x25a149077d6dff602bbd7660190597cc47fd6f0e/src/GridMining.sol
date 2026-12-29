// SPDX-License-Identifier: MIT
//
//   Gridstake (GRID)
//   Website: https://gridstake.vip
//   X:       https://x.com/gridstake
//
pragma solidity 0.8.26;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

interface IGridToken is IERC20 {
    function mint(address to, uint256 amount) external;
    function maxSupply() external view returns (uint256);
}

interface IRandomnessOracle {
    function randomnessFor(uint256 closeTime, bytes calldata signature)
        external
        view
        returns (bytes32 randomness, uint64 round);
}

/// @title GridMining
/// @notice The canonical game. Each epoch miners deploy ETH across a 5x5 grid.
///         A verifiable drand beacon picks one winning block. Wallets on that
///         block split the ETH pot pro rata and earn GRID emissions.
///
///         Accounting is O(1) per settlement: nothing ever loops over players.
///         Stakes are tracked in units of 1e12 wei packed four-per-slot.
contract GridMining is Ownable2Step, ReentrancyGuard {
    using SafeERC20 for IERC20;

    // ------------------------------------------------------------ constants

    uint256 public constant BLOCKS = 25;
    uint256 public constant SOLO_BLOCKS = 10;
    /// @notice Stake granularity. All deployments are multiples of this.
    uint256 public constant UNIT = 1e12;
    uint256 public constant BPS = 10_000;
    /// @notice Taken from every deployed wei.
    uint256 public constant ADMIN_FEE_BPS = 100;
    /// @notice Share of losing-block stake (after admin fee) sent to the Treasury.
    uint256 public constant TREASURY_BPS = 1_000;
    /// @notice Paid to a wallet's referrer, as a share of that wallet's deployed volume.
    ///         Funded out of the Treasury cut (falling back to the admin fee).
    uint256 public constant REFERRAL_BPS = 45;
    /// @notice Fee on claiming mined GRID, shared among the other wallets still holding unclaimed GRID.
    uint256 public constant REALIZE_FEE_BPS = 1_000;
    /// @notice Extra emission into the jackpot, as a share of the block reward.
    uint256 public constant POT_BPS = 2_000;
    /// @notice Emission steps: reward falls by 1/8 of base for every 1/8 of the cap minted.
    uint256 public constant EMISSION_STEPS = 8;

    uint256 private constant LANE = type(uint64).max;
    uint256 private constant ACC = 1e27;

    // ----------------------------------------------------------- immutables

    IGridToken public immutable token;
    IRandomnessOracle public immutable oracle;
    address public immutable treasury;
    /// @notice Epoch length in seconds.
    uint256 public immutable epochDuration;
    /// @notice GRID minted to the winning block per epoch at step 0.
    uint256 public immutable baseReward;
    /// @notice The jackpot pays out with probability 1/potOdds per winning epoch.
    uint256 public immutable potOdds;
    /// @notice Minimum stake per block, in units.
    uint64 public immutable minUnits;

    // --------------------------------------------------------------- config

    address public feeCollector;
    /// @notice Only this address (the liquidity hook) can start the game, so
    ///         trading and mining open in the same transaction.
    address public launcher;
    /// @notice Gas reimbursed (at basefee * 1.25) to whoever settles an epoch.
    uint32 public settleGas = 420_000;
    /// @notice Gas reimbursed to whoever executes an Auto deployment.
    uint32 public autoGas = 200_000;

    // ---------------------------------------------------------------- state

    /// @notice Timestamp of the start of epoch 0. Zero until launched.
    uint256 public genesis;

    struct Epoch {
        uint96 totalUnits;
        uint96 referredUnits;
        uint32 soloMask;
        uint8 winningBlock;
        bool settled;
        bool soloWin;
        bool potHit;
        uint128 winnersPool; // wei shared pro rata by the winning block
        uint128 sharedReward; // GRID shared pro rata by the winning block
        uint128 soloReward; // GRID for the single solo winner
        uint64 winnerUnits; // total units on the winning block
        uint64 soloPoint; // winning offset inside the winning block's stake
    }

    struct Position {
        uint32 mask;
        uint64 units; // per selected block
        bool checkpointed;
    }

    struct Auto {
        uint32 mask; // fixed selection (ignored when randomCount > 0)
        uint8 randomCount; // >0: pick this many pseudo-random blocks each epoch
        uint64 units; // per block
        uint32 epochsLeft;
        uint96 balance; // prepaid wei
        uint24 maxFeeGwei; // cap on the per-epoch executor fee
    }

    mapping(uint256 epoch => Epoch) public epochs;
    mapping(uint256 epoch => uint256[7]) private _blockUnits;
    mapping(uint256 epoch => mapping(address => Position)) public positions;
    mapping(uint256 epoch => mapping(address => mapping(uint256 => uint256))) private _soloStarts;
    mapping(address => uint256) private _lastEpochPlusOne;

    mapping(address => Auto) public autos;
    mapping(address => address) public referrerOf;
    mapping(address => uint256) public referralEarned;

    /// @notice ETH owed to an account (winnings, referral rewards, fees, bounties).
    mapping(address => uint256) public pendingEth;

    /// @notice Jackpot balance.
    uint256 public gridPot;
    uint256 public totalUnrealized;
    uint256 public accFeePerShare;
    mapping(address => uint256) private _unrealized;
    mapping(address => uint256) private _feeDebt;
    mapping(address => uint256) private _realized;

    // --------------------------------------------------------------- events

    event Launched(uint256 genesis);
    event Deployed(uint256 indexed epoch, address indexed user, uint32 mask, uint64 unitsPerBlock, bool auto_);
    event Settled(
        uint256 indexed epoch,
        uint64 drandRound,
        uint8 winningBlock,
        uint256 totalWei,
        uint256 winnersPool,
        uint256 treasuryCut,
        uint256 blockReward,
        bool soloWin,
        bool potHit,
        uint256 potPaid
    );
    event Checkpointed(uint256 indexed epoch, address indexed user, uint256 ethWon, uint256 gridWon, bool soloWinner);
    event GridClaimed(address indexed user, uint256 unrealizedClaimed, uint256 fee, uint256 paid);
    event EthWithdrawn(address indexed account, uint256 amount);
    event ReferrerSet(address indexed user, address indexed referrer);
    event ReferralPaid(address indexed referrer, address indexed user, uint256 amount);
    event AutoSet(address indexed user, uint32 mask, uint8 randomCount, uint64 units, uint32 epochs, uint256 balance);
    event AutoCancelled(address indexed user, uint256 refunded);

    // --------------------------------------------------------------- errors

    error NotLauncher();
    error AlreadyLaunched();
    error NotLaunched();
    error InvalidMask();
    error InvalidAmount();
    error BelowMinimum();
    error AlreadyDeployed();
    error LaneOverflow();
    error EpochNotClosed();
    error AlreadySettled();
    error EmptyEpoch();
    error InvalidReferrer();
    error InsufficientBalance();
    error NothingToWithdraw();
    error TransferFailed();
    error OutOfBounds();

    constructor(
        IGridToken token_,
        IRandomnessOracle oracle_,
        address treasury_,
        address feeCollector_,
        uint256 epochDuration_,
        uint256 baseReward_,
        uint256 potOdds_,
        uint256 minStakePerBlock_
    ) Ownable(msg.sender) {
        require(address(token_) != address(0) && address(oracle_) != address(0), "zero");
        require(treasury_ != address(0) && feeCollector_ != address(0), "zero");
        require(epochDuration_ >= 60 && potOdds_ > 0, "params");
        require(minStakePerBlock_ >= UNIT && minStakePerBlock_ % UNIT == 0, "min");
        token = token_;
        oracle = oracle_;
        treasury = treasury_;
        feeCollector = feeCollector_;
        epochDuration = epochDuration_;
        baseReward = baseReward_;
        potOdds = potOdds_;
        minUnits = uint64(minStakePerBlock_ / UNIT);
    }

    // ---------------------------------------------------------------- admin

    function setLauncher(address launcher_) external onlyOwner {
        if (genesis != 0) revert AlreadyLaunched();
        launcher = launcher_;
    }

    function setFeeCollector(address feeCollector_) external onlyOwner {
        require(feeCollector_ != address(0), "zero");
        feeCollector = feeCollector_;
    }

    function setGasAllowances(uint32 settleGas_, uint32 autoGas_) external onlyOwner {
        if (settleGas_ > 1_000_000 || autoGas_ > 500_000) revert OutOfBounds();
        settleGas = settleGas_;
        autoGas = autoGas_;
    }

    /// @notice Opens mining. Called by the liquidity hook inside its launch transaction.
    function start() external {
        if (msg.sender != launcher) revert NotLauncher();
        if (genesis != 0) revert AlreadyLaunched();
        genesis = block.timestamp;
        emit Launched(block.timestamp);
    }

    // ---------------------------------------------------------------- views

    function currentEpoch() public view returns (uint256) {
        if (genesis == 0) revert NotLaunched();
        return (block.timestamp - genesis) / epochDuration;
    }

    function epochStart(uint256 epoch) public view returns (uint256) {
        return genesis + epoch * epochDuration;
    }

    function epochClose(uint256 epoch) public view returns (uint256) {
        return genesis + (epoch + 1) * epochDuration;
    }

    /// @notice Which blocks are "solo" in an epoch. Deterministic and public in advance.
    function soloMaskOf(uint256 epoch) public view returns (uint32 mask) {
        mask = epochs[epoch].soloMask;
        if (mask == 0) mask = _computeSoloMask(epoch);
    }

    /// @notice Total units staked on each of the 25 blocks.
    function blockUnits(uint256 epoch) public view returns (uint64[25] memory out) {
        uint256[7] storage lanes = _blockUnits[epoch];
        for (uint256 b; b < BLOCKS; ++b) {
            out[b] = uint64((lanes[b >> 2] >> ((b & 3) * 64)) & LANE);
        }
    }

    /// @notice GRID reward for the next winning block, before the jackpot add-on.
    function currentReward() public view returns (uint256) {
        uint256 cap = token.maxSupply();
        uint256 supply = token.totalSupply();
        if (supply >= cap) return 0;
        uint256 step = (supply * EMISSION_STEPS) / cap;
        return (baseReward * (EMISSION_STEPS - step)) / EMISSION_STEPS;
    }

    /// @notice What `user` would receive by checkpointing `epoch`.
    function pendingFor(uint256 epoch, address user)
        public
        view
        returns (uint256 ethWon, uint256 gridWon, bool soloWinner)
    {
        Position memory pos = positions[epoch][user];
        Epoch storage ep = epochs[epoch];
        if (pos.units == 0 || pos.checkpointed || !ep.settled) return (0, 0, false);
        return _winnings(epoch, user, pos, ep);
    }

    /// @return unrealized Mined GRID, subject to the realizing fee when claimed.
    /// @return realized GRID earned from other miners' realizing fees, claimable fee-free.
    function gridBalances(address user) public view returns (uint256 unrealized, uint256 realized) {
        unrealized = _unrealized[user];
        uint256 acc = (unrealized * accFeePerShare) / ACC;
        uint256 debt = _feeDebt[user];
        realized = _realized[user] + (acc > debt ? acc - debt : 0);
    }

    // --------------------------------------------------------------- mining

    /// @notice Deploy msg.value split equally across the blocks set in `mask`
    ///         (bit i = block i) for the current epoch. One deployment per
    ///         wallet per epoch.
    /// @param referrer Optional; bound permanently on first use.
    function deploy(uint32 mask, address referrer) external payable {
        uint256 count = _popcount(mask);
        if (count == 0) revert InvalidMask();
        uint256 perBlock = msg.value / count;
        if (perBlock * count != msg.value || perBlock % UNIT != 0) revert InvalidAmount();
        if (referrer != address(0) && referrerOf[msg.sender] == address(0)) _setReferrer(msg.sender, referrer);
        _deploy(msg.sender, currentEpoch(), mask, uint64(perBlock / UNIT), false);
    }

    function setReferrer(address referrer) external {
        if (referrerOf[msg.sender] != address(0)) revert InvalidReferrer();
        _setReferrer(msg.sender, referrer);
    }

    function _setReferrer(address user, address referrer) private {
        if (referrer == address(0) || referrer == user) revert InvalidReferrer();
        referrerOf[user] = referrer;
        emit ReferrerSet(user, referrer);
    }

    function _deploy(address user, uint256 epoch, uint32 mask, uint64 units, bool auto_) private {
        if (mask == 0 || mask >= (1 << BLOCKS)) revert InvalidMask();
        if (units < minUnits) revert BelowMinimum();
        Position storage pos = positions[epoch][user];
        if (pos.units != 0) revert AlreadyDeployed();

        // Roll the wallet's previous epoch into its balances if it is ready.
        uint256 last = _lastEpochPlusOne[user];
        if (last != 0 && last - 1 != epoch) _checkpoint(last - 1, user);
        _lastEpochPlusOne[user] = epoch + 1;

        Epoch storage ep = epochs[epoch];
        uint32 solo = ep.soloMask;
        if (solo == 0) {
            solo = _computeSoloMask(epoch);
            ep.soloMask = solo;
        }

        uint256 count;
        {
            uint256[7] storage lanes = _blockUnits[epoch];
            mapping(uint256 => uint256) storage starts = _soloStarts[epoch][user];
            uint256 soloRank;
            uint256 startWord;
            for (uint256 w; w < 7; ++w) {
                uint256 nib = (mask >> (w * 4)) & 0xF;
                if (nib == 0) continue;
                uint256 word = lanes[w];
                for (uint256 i; i < 4; ++i) {
                    if (nib & (1 << i) == 0) continue;
                    uint256 shift = i * 64;
                    uint256 cur = (word >> shift) & LANE;
                    uint256 next = cur + units;
                    if (next > LANE) revert LaneOverflow();
                    word = (word & ~(LANE << shift)) | (next << shift);
                    if ((solo >> (w * 4 + i)) & 1 == 1) {
                        // Remember where this wallet's stake begins inside the block,
                        // so a solo winner can be identified in O(1).
                        startWord |= cur << ((soloRank & 3) * 64);
                        ++soloRank;
                        if (soloRank & 3 == 0) {
                            starts[(soloRank >> 2) - 1] = startWord;
                            startWord = 0;
                        }
                    }
                    ++count;
                }
                lanes[w] = word;
            }
            if (soloRank & 3 != 0) starts[soloRank >> 2] = startWord;
        }

        uint256 totalUnits = uint256(units) * count;
        ep.totalUnits += uint96(totalUnits);
        pos.mask = mask;
        pos.units = units;

        address referrer = referrerOf[user];
        if (referrer != address(0)) {
            ep.referredUnits += uint96(totalUnits);
            uint256 reward = (totalUnits * UNIT * REFERRAL_BPS) / BPS;
            pendingEth[referrer] += reward;
            referralEarned[referrer] += reward;
            emit ReferralPaid(referrer, user, reward);
        }

        emit Deployed(epoch, user, mask, units, auto_);
    }

    // ----------------------------------------------------------- settlement

    /// @notice Settle a closed epoch with its drand beacon. Permissionless: the
    ///         beacon round is fixed by the epoch's close time and the signature
    ///         is verified on-chain, so the caller has no influence on the result.
    ///         The caller is reimbursed for gas from the epoch's Treasury cut.
    function settle(uint256 epoch, bytes calldata signature) external nonReentrant {
        if (genesis == 0) revert NotLaunched();
        if (block.timestamp < epochClose(epoch)) revert EpochNotClosed();
        Epoch storage ep = epochs[epoch];
        if (ep.settled) revert AlreadySettled();
        uint256 total = ep.totalUnits;
        if (total == 0) revert EmptyEpoch();

        (bytes32 rand, uint64 round) = oracle.randomnessFor(epochClose(epoch), signature);

        uint8 winning = uint8(uint256(keccak256(abi.encode(rand, uint256(0)))) % BLOCKS);
        uint256 winnerUnits = (_blockUnits[epoch][winning >> 2] >> ((winning & 3) * 64)) & LANE;

        uint256 totalWei = total * UNIT;
        uint256 adminFee = (totalWei * ADMIN_FEE_BPS) / BPS;
        uint256 treasuryCut;
        uint256 winnersPool;
        if (winnerUnits == 0) {
            // Nobody picked the winning block: the round is vaulted to the Treasury.
            treasuryCut = totalWei - adminFee;
        } else {
            uint256 losingWei = (total - winnerUnits) * UNIT;
            treasuryCut = (losingWei * (BPS - ADMIN_FEE_BPS) * TREASURY_BPS) / (BPS * BPS);
            winnersPool = totalWei - adminFee - treasuryCut;
        }

        // Referral rewards were credited at deploy time; fund them now.
        {
            uint256 owed = (uint256(ep.referredUnits) * UNIT * REFERRAL_BPS) / BPS;
            if (owed <= treasuryCut) {
                treasuryCut -= owed;
            } else {
                adminFee -= owed - treasuryCut; // REFERRAL_BPS < ADMIN_FEE_BPS, cannot underflow
                treasuryCut = 0;
            }
        }

        // Gas reimbursement for the settler.
        {
            uint256 bounty = (uint256(settleGas) * block.basefee * 5) / 4;
            if (bounty > treasuryCut) bounty = treasuryCut;
            if (bounty != 0) {
                treasuryCut -= bounty;
                pendingEth[msg.sender] += bounty;
            }
        }

        ep.settled = true;
        ep.winningBlock = winning;
        ep.winnersPool = uint128(winnersPool);
        ep.winnerUnits = uint64(winnerUnits);

        uint256 blockReward;
        uint256 potPaid;
        bool soloWin;
        bool potHit;
        if (winnerUnits != 0) {
            uint256 potAdd;
            (blockReward, potAdd) = _emission();
            if (blockReward + potAdd != 0) token.mint(address(this), blockReward + potAdd);
            uint256 pot = gridPot + potAdd;

            soloWin = (ep.soloMask >> winning) & 1 == 1;
            uint256 shared;
            if (soloWin) {
                ep.soloWin = true;
                ep.soloReward = uint128(blockReward);
                ep.soloPoint = uint64(uint256(keccak256(abi.encode(rand, uint256(1)))) % winnerUnits);
            } else {
                shared = blockReward;
            }
            if (pot != 0 && uint256(keccak256(abi.encode(rand, uint256(2)))) % potOdds == 0) {
                potHit = true;
                potPaid = pot;
                shared += pot;
                pot = 0;
                ep.potHit = true;
            }
            gridPot = pot;
            ep.sharedReward = uint128(shared);
        }

        pendingEth[feeCollector] += adminFee;
        pendingEth[treasury] += treasuryCut;

        emit Settled(
            epoch, round, winning, totalWei, winnersPool, treasuryCut, blockReward, soloWin, potHit, potPaid
        );
    }

    function _emission() private view returns (uint256 blockReward, uint256 potAdd) {
        uint256 cap = token.maxSupply();
        uint256 supply = token.totalSupply();
        if (supply >= cap) return (0, 0);
        uint256 room = cap - supply;
        uint256 step = (supply * EMISSION_STEPS) / cap;
        blockReward = (baseReward * (EMISSION_STEPS - step)) / EMISSION_STEPS;
        if (blockReward > room) blockReward = room;
        potAdd = (blockReward * POT_BPS) / BPS;
        if (potAdd > room - blockReward) potAdd = room - blockReward;
    }

    // ---------------------------------------------------------- checkpoints

    /// @notice Move a wallet's winnings for settled epochs into its claimable
    ///         balances. Anyone may call this for anyone; epochs that are not
    ///         ready or were already processed are skipped.
    function checkpoint(address user, uint256[] calldata epochList) external nonReentrant {
        for (uint256 i; i < epochList.length; ++i) {
            _checkpoint(epochList[i], user);
        }
    }

    function _checkpoint(uint256 epoch, address user) private {
        Position storage posRef = positions[epoch][user];
        Position memory pos = posRef;
        if (pos.units == 0 || pos.checkpointed) return;
        Epoch storage ep = epochs[epoch];
        if (!ep.settled) return;
        posRef.checkpointed = true;

        (uint256 ethWon, uint256 gridWon, bool soloWinner) = _winnings(epoch, user, pos, ep);
        if (ethWon != 0) pendingEth[user] += ethWon;
        if (gridWon != 0) _addUnrealized(user, gridWon);
        emit Checkpointed(epoch, user, ethWon, gridWon, soloWinner);
    }

    function _winnings(uint256 epoch, address user, Position memory pos, Epoch storage ep)
        private
        view
        returns (uint256 ethWon, uint256 gridWon, bool soloWinner)
    {
        uint256 winning = ep.winningBlock;
        if ((pos.mask >> winning) & 1 == 0) return (0, 0, false);
        uint256 winnerUnits = ep.winnerUnits;
        ethWon = (uint256(ep.winnersPool) * pos.units) / winnerUnits;
        gridWon = (uint256(ep.sharedReward) * pos.units) / winnerUnits;
        if (ep.soloWin) {
            uint256 rank = _popcount(pos.mask & ep.soloMask & uint32((1 << winning) - 1));
            uint256 begin = (_soloStarts[epoch][user][rank >> 2] >> ((rank & 3) * 64)) & LANE;
            uint256 point = ep.soloPoint;
            if (point >= begin && point < begin + pos.units) {
                soloWinner = true;
                gridWon += ep.soloReward;
            }
        }
    }

    // --------------------------------------------------------------- claims

    /// @notice Send an account the ETH it is owed. Callable by anyone.
    function withdrawEth(address account) external nonReentrant {
        uint256 amount = pendingEth[account];
        if (amount == 0) revert NothingToWithdraw();
        pendingEth[account] = 0;
        (bool ok,) = account.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit EthWithdrawn(account, amount);
    }

    /// @notice Claim `amount` of mined (unrealized) GRID, paying the realizing
    ///         fee, plus all fee-free realized GRID. Pass 0 to claim only the
    ///         realized balance.
    function claimGrid(uint256 amount) external nonReentrant {
        address user = msg.sender;
        _harvest(user);
        uint256 balance = _unrealized[user];
        if (amount > balance) revert InsufficientBalance();

        uint256 fee;
        if (amount != 0) {
            balance -= amount;
            _unrealized[user] = balance;
            uint256 remaining = totalUnrealized - amount;
            totalUnrealized = remaining;
            fee = (amount * REALIZE_FEE_BPS) / BPS;
            // The fee is shared by every OTHER wallet still holding unclaimed GRID.
            uint256 others = remaining - balance;
            if (others != 0) {
                accFeePerShare += (fee * ACC) / others;
            } else {
                gridPot += fee; // nobody else to share it with: feed the jackpot
            }
            // Re-base the claimer so it does not collect a share of its own fee.
            _feeDebt[user] = _debtOf(balance);
        }

        uint256 paid = amount - fee + _realized[user];
        if (paid == 0) revert NothingToWithdraw();
        _realized[user] = 0;
        IERC20(address(token)).safeTransfer(user, paid);
        emit GridClaimed(user, amount, fee, paid);
    }

    /// @dev Fee debts are rounded UP and accruals DOWN, so the sum of all credited
    ///      fees can never exceed the fees actually collected.
    function _debtOf(uint256 balance) private view returns (uint256) {
        return (balance * accFeePerShare + ACC - 1) / ACC;
    }

    function _harvest(address user) private {
        uint256 balance = _unrealized[user];
        uint256 acc = (balance * accFeePerShare) / ACC;
        uint256 debt = _feeDebt[user];
        if (acc > debt) _realized[user] += acc - debt;
        _feeDebt[user] = _debtOf(balance);
    }

    function _addUnrealized(address user, uint256 amount) private {
        _harvest(user);
        uint256 balance = _unrealized[user] + amount;
        _unrealized[user] = balance;
        totalUnrealized += amount;
        _feeDebt[user] = _debtOf(balance);
    }

    // ----------------------------------------------------------------- auto

    /// @notice Prepay repeat deployments. Replaces any existing configuration;
    ///         msg.value is added to the prepaid balance. Anyone (normally a
    ///         keeper) can then call `executeAuto` once per epoch and is paid
    ///         a gas-based fee, capped by `maxFeeGwei`, from the balance.
    /// @param mask Fixed block selection; ignored if randomCount > 0.
    /// @param randomCount If > 0, deploy to this many pseudo-random blocks each epoch.
    function setAuto(uint32 mask, uint8 randomCount, uint256 perBlock, uint32 epochCount, uint24 maxFeeGwei)
        external
        payable
    {
        if (randomCount > BLOCKS) revert InvalidMask();
        if (randomCount == 0 && (mask == 0 || mask >= (1 << BLOCKS))) revert InvalidMask();
        if (perBlock % UNIT != 0 || perBlock / UNIT < minUnits || perBlock / UNIT > LANE) revert InvalidAmount();
        Auto storage a = autos[msg.sender];
        uint256 balance = uint256(a.balance) + msg.value;
        if (balance > type(uint96).max) revert InvalidAmount();
        a.mask = mask;
        a.randomCount = randomCount;
        a.units = uint64(perBlock / UNIT);
        a.epochsLeft = epochCount;
        a.balance = uint96(balance);
        a.maxFeeGwei = maxFeeGwei;
        emit AutoSet(msg.sender, mask, randomCount, a.units, epochCount, balance);
    }

    /// @notice Stop Auto and move the unused prepaid balance to `pendingEth`.
    function cancelAuto() external {
        Auto storage a = autos[msg.sender];
        uint256 refund = a.balance;
        delete autos[msg.sender];
        if (refund != 0) pendingEth[msg.sender] += refund;
        emit AutoCancelled(msg.sender, refund);
    }

    /// @notice Deploy the current epoch for each listed Auto wallet. Wallets that
    ///         are inactive, underfunded or already deployed are skipped.
    function executeAuto(address[] calldata users) external nonReentrant {
        uint256 epoch = currentEpoch();
        uint256 gasFee = (uint256(autoGas) * block.basefee * 5) / 4;
        uint256 earned;
        for (uint256 i; i < users.length; ++i) {
            address user = users[i];
            Auto memory a = autos[user];
            if (a.epochsLeft == 0 || positions[epoch][user].units != 0) continue;
            uint32 mask = a.randomCount == 0 ? a.mask : _randomMask(user, epoch, a.randomCount);
            uint256 cost = uint256(a.units) * UNIT * _popcount(mask);
            uint256 fee = gasFee;
            uint256 cap = uint256(a.maxFeeGwei) * 1 gwei;
            if (fee > cap) fee = cap;
            if (a.balance < cost + fee) continue;
            Auto storage s = autos[user];
            s.balance = uint96(a.balance - cost - fee);
            s.epochsLeft = a.epochsLeft - 1;
            earned += fee;
            _deploy(user, epoch, mask, a.units, true);
        }
        if (earned != 0) pendingEth[msg.sender] += earned;
    }

    // ------------------------------------------------------------- internal

    function _computeSoloMask(uint256 epoch) private view returns (uint32 mask) {
        bytes32 seed = keccak256(abi.encode(address(this), "solo", epoch));
        return _pick(seed, SOLO_BLOCKS);
    }

    function _randomMask(address user, uint256 epoch, uint256 count) private pure returns (uint32) {
        return _pick(keccak256(abi.encode(user, "auto", epoch)), count);
    }

    /// @dev Partial Fisher-Yates: choose `count` distinct blocks from 25.
    function _pick(bytes32 seed, uint256 count) private pure returns (uint32 mask) {
        uint8[25] memory idx;
        for (uint256 i; i < BLOCKS; ++i) {
            idx[i] = uint8(i);
        }
        uint256 r = uint256(seed);
        for (uint256 i; i < count; ++i) {
            uint256 j = i + (r % (BLOCKS - i));
            r = uint256(keccak256(abi.encode(r)));
            (idx[i], idx[j]) = (idx[j], idx[i]);
            mask |= uint32(1) << idx[i];
        }
    }

    function _popcount(uint32 x) private pure returns (uint256 c) {
        while (x != 0) {
            x &= x - 1;
            ++c;
        }
    }
}
