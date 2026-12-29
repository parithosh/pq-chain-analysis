// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

interface IDrandQuicknet {
    function roundTime(uint64 round) external pure returns (uint64);
    function verify(uint64 round, bytes memory signature) external view returns (bool);
}

interface ISwapVault {
    function vaultCount(address wallet, address collection) external view returns (uint256);
}

/**
 * @title  The Winner's Circle - raffles and auctions by Unicorn Grand Prix
 * @notice Raffles and auctions of ERC-721 NFTs, paid in the chain's own ETH.
 *
 *         Holders: a wallet with at least `gateMin` NFTs of `gateCollection` (Unicorns). NFTs that wallet keeps in this
 *         vault or in the Unicorn swap vault count too. Where the collection does not live on the same chain, a pass
 *         signed by `gateSigner` says the same thing. A pass only makes its wallet a holder here; it can never touch an
 *         NFT, ETH or a draw.
 *         Only holders can open raffles. Anybody can open an auction, buy tickets and bid.
 *
 *         Raffle: the creator puts in 1 to 10 NFTs and sets a ticket price. Each NFT is one prize. When time is up or
 *         every ticket is sold, a drand round about ten minutes in the future decides: its value does not exist while
 *         tickets are on sale. Anybody can bring the drand signature; this contract checks it, so whoever brings it
 *         has no say in who wins. One ticket wins at most one prize. If fewer than `minTickets` were sold, or no
 *         signature came for 7 days, the NFTs go back and every ticket is refunded.
 *
 *         Auction: 1 to 10 NFTs sold together to the highest bidder. The bid is held here; whoever is outbid gets it
 *         back at once. A bid in the last 10 minutes moves the end to 10 minutes after it.
 *
 *         Fees, taken from what the creator receives and never above MAX_FEE_BPS: `raffleFeeBps` for raffles,
 *         `auctionFeeBps` for auctions, and the lower `holderFeeBps` for auctions opened by holders. A listing keeps the
 *         fee it was opened with; a later change only touches later listings, and a creator names the highest fee they
 *         accept. If `royaltiesOn` was set when an auction was opened, the collection's own ERC-2981 royalty (at most
 *         MAX_ROYALTY_BPS) is paid out of the winning bid too.
 *
 *         What the owner can do: change the fees, the holder rule and the royalty switch for NEW listings, pause NEW listings,
 *         block a wallet from opening listings, refuse deposits of a collection, send a deposited NFT back to its
 *         depositor, and send out an NFT that arrived here without a record. What the owner can not do: pick or change
 *         a winner, move the NFTs or ETH of a listing, or stop a listing that is running from finishing.
 *
 *         If something cannot be delivered, it is kept for its new holder and nothing else gets stuck: an NFT is put
 *         in the vault under the winner's name (withdrawNfts), ETH is kept under the receiver's name (withdraw).
 *
 *         Where this code runs: like the Unicorn swap (version 6), not at the address it was deployed to but at an
 *         address without a private key that handed itself to this code for good (EIP-7702). Collections that only let
 *         a wallet send an NFT treat that address as a wallet, so their NFTs can be prizes too. The first owner, fixed
 *         in this code, sets that address up once with init(). Until then, and for ever at this code's own address,
 *         nothing can be opened or deposited.
 */
contract UGPWinners is Ownable2Step, ReentrancyGuard, IERC721Receiver {
    // ------------------------------------------------------------------ types

    struct Item {
        address collection;
        uint256 tokenId;
    }

    /// @notice what a creator sets. For an auction `price` is the lowest first bid and the three ticket fields must be 0.
    struct Params {
        uint96 price;         // wei per ticket / lowest first bid
        uint40 start;         // unix time, 0 = now
        uint40 duration;      // seconds
        uint32 maxTickets;    // 0 = MAX_TICKETS. Selling the last one closes the raffle early
        uint32 minTickets;    // fewer sold = everybody is refunded
        uint32 maxPerWallet;  // 0 = no limit
        uint16 maxFeeBps;     // the highest fee you accept; opening fails if the fee is above it
    }

    /// @notice a pass for a wallet whose Unicorns are not on this chain. Empty sig = none.
    struct Pass {
        uint40 deadline;
        bytes sig;
    }

    struct Raffle {
        address creator;
        uint96 price;
        uint40 start;
        uint40 end;
        uint32 maxTickets;
        uint32 minTickets;
        uint32 maxPerWallet;
        uint32 sold;
        uint16 feeBps;
        uint8 status;
        uint64 round;  // set when sold out early, and when drawn; 0 = follows from `end`
    }

    struct Auction {
        address creator;
        uint96 minBid;
        address bidder;
        uint96 bid;
        uint40 start;
        uint40 end;
        uint32 bids;
        uint16 feeBps;
        uint8 status;
        bool royalties;
    }

    /// @dev one purchase: tickets from the previous entry's `upTo` (included) to this `upTo` (not included)
    struct Entry {
        address buyer;
        uint96 upTo;
    }

    struct RaffleView {
        uint256 id;
        Raffle raffle;
        uint8 state;
        uint64 round;
        Item[] items;
        address[] winners;
    }

    struct AuctionView {
        uint256 id;
        Auction auction;
        uint8 state;
        uint256 nextBid;
        Item[] items;
    }

    // stored status
    uint8 private constant OPEN = 1;
    uint8 private constant DONE = 2;      // drawn / settled with a winner
    uint8 private constant FAILED = 3;    // raffle: refunds. auction: ended without a bid
    uint8 private constant CANCELLED = 4; // by the creator, before anybody took part

    // what the views report on top of the three final ones above
    uint8 private constant S_UPCOMING = 5;
    uint8 private constant S_LIVE = 6;
    uint8 private constant S_TO_DRAW = 7;   // raffle: closed, waits for drand
    uint8 private constant S_TO_SETTLE = 8; // raffle: call settleFailed. auction: call settleAuction

    uint256 public constant VERSION = 2;
    uint256 public constant MAX_ITEMS = 10;
    uint32 public constant MAX_TICKETS = 1_000_000;
    uint16 public constant MAX_FEE_BPS = 1000;
    uint16 public constant MAX_ROYALTY_BPS = 1000;
    uint256 public constant MIN_RAISE_BPS = 500;
    uint40 public constant EXTEND = 10 minutes;
    uint40 public constant MIN_DURATION = 10 minutes;
    uint40 public constant MAX_DURATION = 30 days;
    uint40 public constant MAX_START_DELAY = 14 days;
    /// @notice drand rounds between the close of a raffle and the round that decides it (3 seconds each)
    uint64 public constant DRAW_DELAY = 200;
    uint40 public constant DRAW_TIMEOUT = 7 days;

    uint256 private constant ITEM_GAS = 300_000; // to deliver one NFT; if it fails the NFT stays in the vault
    uint256 private constant PAY_GAS = 50_000;   // to push ETH; if it fails the ETH waits for withdraw()
    bytes32 private constant PASS_TAG = keccak256("UGPWinners.Pass.v2");

    // ------------------------------------------------------------------ state

    address private immutable SELF;
    address public immutable FIRST_OWNER;
    IDrandQuicknet public immutable DRAND;
    uint64 private immutable GENESIS;
    uint64 private immutable PERIOD;

    address public feeRecipient; // 0 = not set up yet
    uint16 public raffleFeeBps;
    uint16 public auctionFeeBps;
    uint16 public holderFeeBps; // auctions opened by holders
    bool public royaltiesOn;
    bool public paused;

    address public gateCollection;
    uint16 public gateMin; // 0 = everybody counts as a holder
    address public gateSwap;
    address public gateSigner;
    mapping(address => bool) public blocked;

    uint256 public raffleCount;
    uint256 public auctionCount;
    mapping(uint256 => Raffle) private _raffles;
    mapping(uint256 => Item[]) private _raffleItems;
    mapping(uint256 => Entry[]) private _entries;
    mapping(uint256 => address[]) private _winners;
    /// @notice tickets a wallet bought in a raffle (0 again after a refund)
    mapping(uint256 => mapping(address => uint32)) public ticketsOf;
    mapping(uint256 => Auction) private _auctions;
    mapping(uint256 => Item[]) private _auctionItems;

    /// @notice ETH that could not be pushed to a wallet and waits for it
    mapping(address => uint256) public owed;

    /// @notice who an NFT in the vault belongs to (0 = not in the vault, or in a listing)
    mapping(address => mapping(uint256 => address)) public vaultOwner;
    mapping(address => mapping(address => uint256)) public vaultCount; // wallet => collection => count
    mapping(address => Item[]) private _vault;
    mapping(address => mapping(uint256 => uint256)) private _vaultPos; // 1-based
    /// @notice true while an NFT is in a running raffle or auction
    mapping(address => mapping(uint256 => bool)) public locked;
    /// @notice true once this address has sent an NFT of the collection on, proving it is able to
    mapping(address => bool) public vaultTested;
    mapping(address => bool) public depositsOff;

    // ------------------------------------------------------------------ events & errors

    event RaffleOpened(uint256 indexed id, address indexed creator, uint256 price, uint256 start, uint256 end, uint256 items);
    event TicketsBought(uint256 indexed id, address indexed buyer, uint256 count, uint256 sold);
    event RaffleClosed(uint256 indexed id, uint256 round);
    event RaffleDrawn(uint256 indexed id, uint256 round, address[] winners, uint256[] tickets);
    event RaffleFailed(uint256 indexed id);
    event RaffleCancelled(uint256 indexed id);
    event Refunded(uint256 indexed id, address indexed who, uint256 amount);
    event AuctionOpened(uint256 indexed id, address indexed creator, uint256 minBid, uint256 start, uint256 end, uint256 items);
    event BidPlaced(uint256 indexed id, address indexed bidder, uint256 amount, address outbid, uint256 end);
    event AuctionSettled(uint256 indexed id, address indexed winner, uint256 amount, uint256 fee, uint256 royalty);
    event AuctionCancelled(uint256 indexed id);
    event Delivered(address indexed collection, uint256 tokenId, address indexed to, bool toWallet);
    event Paid(address indexed to, uint256 amount, bool pushed);
    event Deposited(address indexed owner, address indexed collection, uint256 tokenId);
    event Withdrawn(address indexed owner, address indexed collection, uint256 tokenId);
    event VaultTested(address indexed collection);
    event FeesSet(uint16 raffleBps, uint16 auctionBps, uint16 holderBps, address recipient, bool royaltiesOn);
    event GateSet(address collection, uint16 min, address swap, address signer);
    event PausedSet(bool paused);
    event BlockedSet(address indexed who, bool blocked);
    event DepositsSet(address indexed collection, bool off);

    error IsPaused();
    error BadInput();
    error NotAllowed();      // blocked, a bad pass, or a raffle by somebody who is not a holder
    error FeeAbove(uint256 feeBps);
    error NotOwnerOfToken(address collection, uint256 tokenId);
    error TransferFailed(address collection, uint256 tokenId);
    error DepositsOff(address collection);
    error NotLive();
    error SoldOut();
    error WalletLimit();
    error WrongValue(uint256 expected);
    error OwnListing();
    error NotCreator();
    error HasEntries();
    error NotReady();
    error BadSignature();
    error BidTooLow(uint256 lowest);
    error LowGas();
    error NothingOwed();
    error EthSendFailed();

    // ------------------------------------------------------------------ setup

    constructor(address firstOwner, address drand) Ownable(firstOwner) {
        SELF = address(this);
        FIRST_OWNER = firstOwner;
        DRAND = IDrandQuicknet(drand);
        uint64 g = IDrandQuicknet(drand).roundTime(1);
        uint64 p = IDrandQuicknet(drand).roundTime(2) - g;
        if (p == 0 || IDrandQuicknet(drand).roundTime(1001) != g + 1000 * p) revert BadInput();
        GENESIS = g;
        PERIOD = p;
    }

    /// @notice Set up the keyless address, once. Only FIRST_OWNER, and never at this code's own address.
    function init(
        address recipient,
        uint16 raffleBps,
        uint16 auctionBps,
        uint16 holderBps,
        bool royaltiesOn_,
        address collection,
        uint16 min,
        address swap,
        address signer
    ) external {
        if (address(this) == SELF || msg.sender != FIRST_OWNER || feeRecipient != address(0)) revert BadInput();
        _transferOwnership(FIRST_OWNER);
        _setFees(raffleBps, auctionBps, holderBps, recipient, royaltiesOn_);
        _setGate(collection, min, swap, signer);
    }

    function _live() private view {
        if (paused || feeRecipient == address(0) || address(this) == SELF) revert IsPaused();
    }

    // ------------------------------------------------------------------ opening a listing

    /**
     * @notice Open a raffle (holders only). Each NFT must be yours: in the vault, or in your wallet with setApprovalForAll given to
     *         this address. (One NFT straight from the wallet, without an approval: see onERC721Received.)
     */
    function openRaffle(Item[] calldata items, Params calldata p, Pass calldata pass) external nonReentrant returns (uint256 id) {
        bool holder = _checkGate(msg.sender, 0, pass);
        _take(items, msg.sender);
        return _openRaffle(items, p, msg.sender, holder);
    }

    /// @notice Open an auction: all the NFTs together to the highest bidder. Same rules for the NFTs as openRaffle.
    function openAuction(Item[] calldata items, Params calldata p, Pass calldata pass) external nonReentrant returns (uint256 id) {
        bool holder = _checkGate(msg.sender, 0, pass);
        _take(items, msg.sender);
        return _openAuction(items, p, msg.sender, holder);
    }

    /**
     * @notice The holder sends an NFT here with safeTransferFrom.
     *         Empty data: it goes in the vault, under the wallet it came from.
     *         data = abi.encode(uint8 kind, Params, Pass): it opens a raffle (kind 1) or an auction (kind 2) of that NFT
     *         in the same transaction.
     *         The first NFT of a collection ever sent here is a test and goes straight back, whatever the data: if the
     *         collection does not let this address send, the whole transfer reverts and nothing moves.
     */
    function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data) external nonReentrant returns (bytes4) {
        address c = msg.sender;
        _live();
        if (depositsOff[c]) revert DepositsOff(c);
        if (from == address(0) || from == address(this)) revert BadInput();
        if (_ownerOf(c, tokenId) != address(this) || locked[c][tokenId] || vaultOwner[c][tokenId] != address(0)) revert BadInput();
        if (!vaultTested[c]) {
            _test(c, tokenId, from);
        } else if (data.length == 0) {
            _credit(c, tokenId, from);
            emit Deposited(from, c, tokenId);
        } else {
            if (operator != from) revert BadInput();
            (uint8 kind, Params memory p, Pass memory pass) = abi.decode(data, (uint8, Params, Pass));
            bool holder = _checkGate(from, c == gateCollection ? 1 : 0, pass); // the one just sent still counts
            locked[c][tokenId] = true;
            Item[] memory items = new Item[](1);
            items[0] = Item(c, tokenId);
            if (kind == 1) _openRaffle(items, p, from, holder);
            else if (kind == 2) _openAuction(items, p, from, holder);
            else revert BadInput();
        }
        return IERC721Receiver.onERC721Received.selector;
    }

    function _openRaffle(Item[] memory items, Params memory p, address creator, bool holder) private returns (uint256 id) {
        if (!holder) revert NotAllowed();
        if (raffleFeeBps > p.maxFeeBps) revert FeeAbove(raffleFeeBps);
        (uint40 start, uint40 end) = _times(p);
        if (p.maxTickets == 0) p.maxTickets = MAX_TICKETS;
        if (p.minTickets == 0) p.minTickets = 1;
        if (p.maxTickets > MAX_TICKETS || p.minTickets > p.maxTickets) revert BadInput();
        id = ++raffleCount;
        _raffles[id] = Raffle({
            creator: creator,
            price: p.price,
            start: start,
            end: end,
            maxTickets: p.maxTickets,
            minTickets: p.minTickets,
            maxPerWallet: p.maxPerWallet,
            sold: 0,
            feeBps: raffleFeeBps,
            status: OPEN,
            round: 0
        });
        for (uint256 i = 0; i < items.length; i++) _raffleItems[id].push(items[i]);
        emit RaffleOpened(id, creator, p.price, start, end, items.length);
    }

    function _openAuction(Item[] memory items, Params memory p, address creator, bool holder) private returns (uint256 id) {
        uint16 feeBps = holder ? holderFeeBps : auctionFeeBps;
        if (feeBps > p.maxFeeBps) revert FeeAbove(feeBps);
        (uint40 start, uint40 end) = _times(p);
        if (p.maxTickets != 0 || p.minTickets != 0 || p.maxPerWallet != 0) revert BadInput();
        id = ++auctionCount;
        _auctions[id] = Auction({
            creator: creator,
            minBid: p.price,
            bidder: address(0),
            bid: 0,
            start: start,
            end: end,
            bids: 0,
            feeBps: feeBps,
            status: OPEN,
            royalties: royaltiesOn
        });
        for (uint256 i = 0; i < items.length; i++) _auctionItems[id].push(items[i]);
        emit AuctionOpened(id, creator, p.price, start, end, items.length);
    }

    function _times(Params memory p) private view returns (uint40 start, uint40 end) {
        if (p.price == 0 || p.duration < MIN_DURATION || p.duration > MAX_DURATION) revert BadInput();
        start = p.start == 0 ? uint40(block.timestamp) : p.start;
        if (start < block.timestamp || start > block.timestamp + MAX_START_DELAY) revert BadInput();
        end = start + p.duration;
    }

    /// @dev lock the creator's NFTs for a listing, out of the vault or out of the wallet
    function _take(Item[] calldata items, address from) private {
        if (items.length == 0 || items.length > MAX_ITEMS) revert BadInput();
        for (uint256 i = 0; i < items.length; i++) {
            address c = items[i].collection;
            uint256 t = items[i].tokenId;
            address o = _ownerOf(c, t);
            if (o == address(this)) {
                if (vaultOwner[c][t] != from) revert NotOwnerOfToken(c, t);
                _vaultRemove(c, t, from);
            } else {
                if (o != from) revert NotOwnerOfToken(c, t);
                if (depositsOff[c]) revert DepositsOff(c);
                _pull(c, t, from);
                if (!vaultTested[c]) {
                    _test(c, t, from);
                    _pull(c, t, from);
                }
            }
            locked[c][t] = true;
        }
    }

    function _pull(address c, uint256 t, address from) private {
        IERC721(c).transferFrom(from, address(this), t);
        if (_ownerOf(c, t) != address(this)) revert TransferFailed(c, t);
    }

    /// @dev send the first NFT of a collection straight back, to prove this address is able to
    function _test(address c, uint256 t, address to) private {
        vaultTested[c] = true;
        IERC721(c).transferFrom(address(this), to, t);
        if (_ownerOf(c, t) != to) revert TransferFailed(c, t);
        emit VaultTested(c);
    }

    // ------------------------------------------------------------------ who is a holder

    /// @notice Unicorns a wallet has: in the wallet, in this vault and in the swap vault
    function gateCount(address wallet) public view returns (uint256 n) {
        address c = gateCollection;
        if (c == address(0)) return 0;
        n = vaultCount[wallet][c] + _readUint(c, abi.encodeCall(IERC721.balanceOf, (wallet)));
        if (gateSwap != address(0)) n += _readUint(gateSwap, abi.encodeCall(ISwapVault.vaultCount, (wallet, c)));
    }

    /// @notice can this wallet open raffles (without a pass), and what fee would its auction have now
    function termsOf(address wallet) external view returns (bool canRaffle, bool canAuction, uint16 auctionBps) {
        bool holder = gateCount(wallet) >= gateMin;
        canAuction = !blocked[wallet];
        return (holder && canAuction, canAuction, holder ? holderFeeBps : auctionFeeBps);
    }

    /// @notice what a pass signs
    function passDigest(address wallet, uint40 deadline) public view returns (bytes32) {
        return keccak256(abi.encode(PASS_TAG, block.chainid, address(this), wallet, deadline));
    }

    /// @dev is `wallet` a holder. Reverts if nothing can be opened now, if it is blocked, or if it brought a bad pass.
    function _checkGate(address wallet, uint256 extra, Pass memory pass) private view returns (bool) {
        _live();
        if (blocked[wallet]) revert NotAllowed();
        if (gateCount(wallet) + extra >= gateMin) return true;
        if (pass.sig.length == 0) return false;
        if (gateSigner == address(0) || pass.deadline < block.timestamp) revert NotAllowed();
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(passDigest(wallet, pass.deadline), pass.sig);
        if (err != ECDSA.RecoverError.NoError || signer != gateSigner) revert NotAllowed();
        return true;
    }

    // ------------------------------------------------------------------ raffles

    /// @notice Buy `count` tickets. Send exactly price * count.
    function buyTickets(uint256 id, uint32 count) external payable nonReentrant {
        Raffle storage r = _raffles[id];
        if (_raffleState(r) != S_LIVE) revert NotLive();
        if (r.creator == msg.sender) revert OwnListing();
        if (count == 0) revert BadInput();
        if (count > r.maxTickets - r.sold) revert SoldOut();
        if (msg.value != uint256(r.price) * count) revert WrongValue(uint256(r.price) * count);
        uint32 mine = ticketsOf[id][msg.sender] + count;
        if (r.maxPerWallet != 0 && mine > r.maxPerWallet) revert WalletLimit();
        ticketsOf[id][msg.sender] = mine;
        uint32 sold = r.sold + count;
        r.sold = sold;
        Entry[] storage es = _entries[id];
        uint256 n = es.length;
        if (n != 0 && es[n - 1].buyer == msg.sender) es[n - 1].upTo = sold;
        else es.push(Entry(msg.sender, sold));
        emit TicketsBought(id, msg.sender, count, sold);
        if (sold == r.maxTickets) {
            uint64 round = _roundAt(block.timestamp) + DRAW_DELAY;
            r.round = round;
            emit RaffleClosed(id, round);
        }
    }

    /// @notice Draw a closed raffle with the drand signature of its round (uncompressed, 128 bytes). Anybody can.
    function draw(uint256 id, bytes calldata signature) external nonReentrant {
        Raffle storage r = _raffles[id];
        if (_raffleState(r) != S_TO_DRAW) revert NotReady();
        uint64 round = _roundOf(r);
        if (!DRAND.verify(round, signature)) revert BadSignature();
        r.status = DONE;
        r.round = round;

        address creator = r.creator;
        uint256 sold = r.sold;
        Item[] storage items = _raffleItems[id];
        uint256 n = items.length;
        uint256 k = n < sold ? n : sold; // prizes that can be won: one per ticket at most
        uint256[] memory tickets = _pick(keccak256(abi.encode(signature, block.chainid, address(this), id)), sold, k);
        address[] memory who = new address[](k);
        for (uint256 i = 0; i < k; i++) {
            who[i] = _buyerOf(id, tickets[i]);
            _winners[id].push(who[i]);
        }
        emit RaffleDrawn(id, round, who, tickets);
        for (uint256 i = 0; i < n; i++) _deliver(items[i], i < k ? who[i] : creator);

        uint256 total = uint256(r.price) * sold;
        uint256 fee = (total * r.feeBps) / 10_000;
        _pay(feeRecipient, fee);
        _pay(creator, total - fee);
    }

    /// @notice Close a raffle that sold fewer tickets than its minimum, or was not drawn for 7 days. NFTs go back to the
    ///         creator, tickets can be refunded. Anybody can call.
    function settleFailed(uint256 id) external nonReentrant {
        Raffle storage r = _raffles[id];
        if (_raffleState(r) != S_TO_SETTLE) revert NotReady();
        r.status = FAILED;
        emit RaffleFailed(id);
        _deliverAll(_raffleItems[id], r.creator);
    }

    /// @notice Send the refunds of a failed raffle, each to the wallet that bought. Anybody can call, for anybody.
    function refund(uint256 id, address[] calldata wallets) external nonReentrant {
        Raffle storage r = _raffles[id];
        if (r.status != FAILED) revert NotReady();
        uint256 price = r.price;
        for (uint256 i = 0; i < wallets.length; i++) {
            uint256 amount = price * ticketsOf[id][wallets[i]];
            if (amount == 0) continue;
            ticketsOf[id][wallets[i]] = 0;
            emit Refunded(id, wallets[i], amount);
            _pay(wallets[i], amount);
        }
    }

    /// @notice The creator takes back a raffle nobody has bought a ticket in.
    function cancelRaffle(uint256 id) external nonReentrant {
        Raffle storage r = _raffles[id];
        if (r.creator != msg.sender) revert NotCreator();
        if (r.status != OPEN) revert NotReady();
        if (r.sold != 0) revert HasEntries();
        r.status = CANCELLED;
        emit RaffleCancelled(id);
        _deliverAll(_raffleItems[id], msg.sender);
    }

    /**
     * @notice The winning tickets for a seed: `k` different numbers from 0 to sold-1, the i-th for the i-th prize. Public
     *         so that anybody can recompute a draw. seed = keccak256(abi.encode(signature, chainid, this address, id)).
     */
    function pickTickets(bytes32 seed, uint256 sold, uint256 k) external pure returns (uint256[] memory) {
        if (k > sold || k > MAX_ITEMS) revert BadInput();
        return _pick(seed, sold, k);
    }

    function _pick(bytes32 seed, uint256 sold, uint256 k) private pure returns (uint256[] memory out) {
        out = new uint256[](k);
        uint256[] memory taken = new uint256[](k); // the same numbers, ascending
        for (uint256 i = 0; i < k; i++) {
            // the x-th ticket among those not taken yet
            uint256 x = uint256(keccak256(abi.encode(seed, i))) % (sold - i);
            uint256 j = 0;
            while (j < i && x >= taken[j]) {
                x++;
                j++;
            }
            for (uint256 m = i; m > j; m--) taken[m] = taken[m - 1];
            taken[j] = x;
            out[i] = x;
        }
    }

    function _buyerOf(uint256 id, uint256 ticket) private view returns (address) {
        Entry[] storage es = _entries[id];
        uint256 lo = 0;
        uint256 hi = es.length - 1;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            if (es[mid].upTo > ticket) hi = mid;
            else lo = mid + 1;
        }
        return es[lo].buyer;
    }

    function _roundAt(uint256 t) private view returns (uint64) {
        return t <= GENESIS ? 1 : uint64((t - GENESIS) / PERIOD) + 1;
    }

    function _roundOf(Raffle storage r) private view returns (uint64) {
        return r.round != 0 ? r.round : _roundAt(r.end) + DRAW_DELAY;
    }

    function _raffleState(Raffle storage r) private view returns (uint8) {
        uint8 s = r.status;
        if (s != OPEN) return s;
        if (block.timestamp < r.start) return S_UPCOMING;
        if (r.sold < r.maxTickets && block.timestamp < r.end) return S_LIVE;
        if (r.sold < r.minTickets) return S_TO_SETTLE;
        return block.timestamp > GENESIS + uint256(_roundOf(r) - 1) * PERIOD + DRAW_TIMEOUT ? S_TO_SETTLE : S_TO_DRAW;
    }

    // ------------------------------------------------------------------ auctions

    /// @notice Bid what you send. The first bid must be at least the minimum, every next one at least 5% more than the last.
    function bid(uint256 id) external payable nonReentrant {
        Auction storage a = _auctions[id];
        if (_auctionState(a) != S_LIVE) revert NotLive();
        if (a.creator == msg.sender) revert OwnListing();
        uint256 lowest = _nextBid(a);
        if (msg.value < lowest) revert BidTooLow(lowest);
        if (msg.value > type(uint96).max) revert BadInput();
        address last = a.bidder;
        uint256 back = a.bid;
        a.bidder = msg.sender;
        a.bid = uint96(msg.value);
        a.bids += 1;
        if (a.end < block.timestamp + EXTEND) a.end = uint40(block.timestamp) + EXTEND;
        emit BidPlaced(id, msg.sender, msg.value, last, a.end);
        _pay(last, back);
    }

    /// @notice After the end: NFTs to the highest bidder, ETH to the creator. Without a bid the NFTs go back. Anybody can call.
    function settleAuction(uint256 id) external nonReentrant {
        Auction storage a = _auctions[id];
        if (_auctionState(a) != S_TO_SETTLE) revert NotReady();
        address creator = a.creator;
        address winner = a.bidder;
        uint256 amount = a.bid;
        Item[] storage items = _auctionItems[id];
        if (winner == address(0)) {
            a.status = FAILED;
            emit AuctionSettled(id, address(0), 0, 0, 0);
            _deliverAll(items, creator);
            return;
        }
        a.status = DONE;
        uint256 fee = (amount * a.feeBps) / 10_000;
        uint256 royalty = a.royalties ? _payRoyalties(items, amount) : 0;
        emit AuctionSettled(id, winner, amount, fee, royalty);
        _deliverAll(items, winner);
        _pay(feeRecipient, fee);
        _pay(creator, amount - fee - royalty);
    }

    /// @notice The creator takes back an auction nobody has bid in.
    function cancelAuction(uint256 id) external nonReentrant {
        Auction storage a = _auctions[id];
        if (a.creator != msg.sender) revert NotCreator();
        if (a.status != OPEN) revert NotReady();
        if (a.bidder != address(0)) revert HasEntries();
        a.status = CANCELLED;
        emit AuctionCancelled(id);
        _deliverAll(_auctionItems[id], msg.sender);
    }

    /// @dev each NFT counts for an equal part of the bid
    function _payRoyalties(Item[] storage items, uint256 amount) private returns (uint256 total) {
        uint256 part = amount / items.length;
        for (uint256 i = 0; i < items.length; i++) {
            (address to, uint256 r) = _royaltyOf(items[i], part);
            total += r;
            _pay(to, r);
        }
    }

    function _royaltyOf(Item memory it, uint256 price) private view returns (address to, uint256 amount) {
        (bool ok, uint256 a, uint256 b) = _read2(it.collection, abi.encodeWithSelector(0x2a55205a, it.tokenId, price));
        if (!ok || a == 0 || a > type(uint160).max || address(uint160(a)) == address(this)) return (address(0), 0);
        uint256 cap = (price * MAX_ROYALTY_BPS) / 10_000;
        return (address(uint160(a)), b > cap ? cap : b);
    }

    function _nextBid(Auction storage a) private view returns (uint256) {
        if (a.bidder == address(0)) return a.minBid;
        uint256 up = (uint256(a.bid) * MIN_RAISE_BPS) / 10_000;
        return uint256(a.bid) + (up == 0 ? 1 : up);
    }

    function _auctionState(Auction storage a) private view returns (uint8) {
        uint8 s = a.status;
        if (s != OPEN) return s;
        if (block.timestamp < a.start) return S_UPCOMING;
        return block.timestamp < a.end ? S_LIVE : S_TO_SETTLE;
    }

    // ------------------------------------------------------------------ vault and ETH that waits

    /// @notice Take your NFTs out of the vault, to any address. Always works, even while paused.
    function withdrawNfts(Item[] calldata items, address to) external nonReentrant {
        if (to == address(0) || to == address(this)) revert BadInput();
        for (uint256 i = 0; i < items.length; i++) _vaultOut(items[i], msg.sender, to);
    }

    /// @notice Take the ETH that is waiting for you, to any address. Always works.
    function withdraw(address to) external nonReentrant {
        uint256 amount = owed[msg.sender];
        if (amount == 0) revert NothingOwed();
        if (to == address(0) || to == address(this)) revert BadInput();
        owed[msg.sender] = 0;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert EthSendFailed();
        emit Paid(to, amount, true);
    }

    function _vaultOut(Item calldata it, address owner_, address to) private {
        if (owner_ == address(0) || vaultOwner[it.collection][it.tokenId] != owner_) revert NotOwnerOfToken(it.collection, it.tokenId);
        _vaultRemove(it.collection, it.tokenId, owner_);
        emit Withdrawn(owner_, it.collection, it.tokenId);
        IERC721(it.collection).transferFrom(address(this), to, it.tokenId);
        if (_ownerOf(it.collection, it.tokenId) != to) revert TransferFailed(it.collection, it.tokenId);
    }

    function _credit(address c, uint256 t, address to) private {
        vaultOwner[c][t] = to;
        vaultCount[to][c] += 1;
        _vault[to].push(Item(c, t));
        _vaultPos[c][t] = _vault[to].length;
    }

    function _vaultRemove(address c, uint256 t, address owner_) private {
        Item[] storage list = _vault[owner_];
        uint256 pos = _vaultPos[c][t];
        uint256 last = list.length;
        if (pos != last) {
            Item memory moved = list[last - 1];
            list[pos - 1] = moved;
            _vaultPos[moved.collection][moved.tokenId] = pos;
        }
        list.pop();
        delete _vaultPos[c][t];
        delete vaultOwner[c][t];
        vaultCount[owner_][c] -= 1;
    }

    function _deliverAll(Item[] storage items, address to) private {
        uint256 n = items.length;
        for (uint256 i = 0; i < n; i++) _deliver(items[i], to);
    }

    /// @dev NFT of a finished listing to its new holder's wallet; if that fails, to the vault under their name
    function _deliver(Item memory it, address to) private {
        // always the full ITEM_GAS, so the outcome does not depend on the caller's gas limit
        if (gasleft() < ITEM_GAS + ITEM_GAS / 63 + 150_000) revert LowGas();
        locked[it.collection][it.tokenId] = false;
        bool ok;
        try this.selfSend{gas: ITEM_GAS}(it.collection, it.tokenId, to) {
            ok = true;
        } catch {
            _credit(it.collection, it.tokenId, to);
        }
        emit Delivered(it.collection, it.tokenId, to, ok);
    }

    /// @dev only this contract calls it, so that a failing collection can be caught as a whole
    function selfSend(address c, uint256 t, address to) external {
        if (msg.sender != address(this)) revert BadInput();
        IERC721(c).transferFrom(address(this), to, t);
        if (_ownerOf(c, t) != to) revert TransferFailed(c, t);
    }

    /// @dev push ETH with limited gas and without copying the answer; if it fails the amount waits in `owed`
    function _pay(address to, uint256 amount) private {
        if (amount == 0) return;
        // always the full PAY_GAS, so a caller cannot make somebody's payment fail with a low gas limit
        if (gasleft() < PAY_GAS + PAY_GAS / 63 + 35_000) revert LowGas();
        bool ok;
        assembly {
            ok := call(PAY_GAS, to, amount, 0, 0, 0, 0)
        }
        if (!ok) owed[to] += amount;
        emit Paid(to, amount, ok);
    }

    // ------------------------------------------------------------------ views

    /// @notice raffles fromId, fromId-1, ... (newest first), at most `count`. fromId above the last one = the last one
    function getRaffles(uint256 fromId, uint256 count) external view returns (RaffleView[] memory out) {
        if (fromId > raffleCount) fromId = raffleCount;
        if (count > fromId) count = fromId;
        out = new RaffleView[](count);
        for (uint256 i = 0; i < count; i++) {
            uint256 id = fromId - i;
            Raffle storage r = _raffles[id];
            out[i] = RaffleView(id, r, _raffleState(r), _roundOf(r), _raffleItems[id], _winners[id]);
        }
    }

    function getAuctions(uint256 fromId, uint256 count) external view returns (AuctionView[] memory out) {
        if (fromId > auctionCount) fromId = auctionCount;
        if (count > fromId) count = fromId;
        out = new AuctionView[](count);
        for (uint256 i = 0; i < count; i++) {
            uint256 id = fromId - i;
            Auction storage a = _auctions[id];
            out[i] = AuctionView(id, a, _auctionState(a), _nextBid(a), _auctionItems[id]);
        }
    }

    function entryCount(uint256 id) external view returns (uint256) {
        return _entries[id].length;
    }

    /// @notice the purchases of a raffle in order; entry i has the tickets from the previous upTo to its own upTo - 1
    function getEntries(uint256 id, uint256 start, uint256 count) external view returns (Entry[] memory out) {
        Entry[] storage es = _entries[id];
        if (start >= es.length) return out;
        if (count > es.length - start) count = es.length - start;
        out = new Entry[](count);
        for (uint256 i = 0; i < count; i++) out[i] = es[start + i];
    }

    function vaultSize(address wallet) external view returns (uint256) {
        return _vault[wallet].length;
    }

    function vaultOf(address wallet, uint256 start, uint256 count) external view returns (Item[] memory out) {
        Item[] storage list = _vault[wallet];
        if (start >= list.length) return out;
        if (count > list.length - start) count = list.length - start;
        out = new Item[](count);
        for (uint256 i = 0; i < count; i++) out[i] = list[start + i];
    }

    // ------------------------------------------------------------------ owner

    function setFees(uint16 raffleBps, uint16 auctionBps, uint16 holderBps, address recipient, bool royaltiesOn_) external onlyOwner {
        _setFees(raffleBps, auctionBps, holderBps, recipient, royaltiesOn_);
    }

    function setGate(address collection, uint16 min, address swap, address signer) external onlyOwner {
        _setGate(collection, min, swap, signer);
    }

    /// @notice stop NEW listings and deposits. Running ones go on to their end.
    function setPaused(bool p) external onlyOwner {
        paused = p;
        emit PausedSet(p);
    }

    function setBlocked(address who, bool b) external onlyOwner {
        blocked[who] = b;
        emit BlockedSet(who, b);
    }

    /// @notice refuse new deposits of a collection. Either way its next deposit is a test again.
    function setDepositsOff(address collection, bool off) external onlyOwner {
        depositsOff[collection] = off;
        vaultTested[collection] = false;
        emit DepositsSet(collection, off);
    }

    /// @notice send deposited NFTs back to the wallets they belong to, and to nobody else
    function returnToDepositor(Item[] calldata items) external onlyOwner nonReentrant {
        for (uint256 i = 0; i < items.length; i++) {
            address to = vaultOwner[items[i].collection][items[i].tokenId];
            _vaultOut(items[i], to, to);
        }
    }

    /// @notice send out an NFT that came here by a plain transfer, without a record. Never one that is in a listing or
    ///         belongs to somebody in the vault.
    function recoverStray(address collection, uint256 tokenId, address to) external onlyOwner nonReentrant {
        if (to == address(0) || to == address(this)) revert BadInput();
        if (locked[collection][tokenId] || vaultOwner[collection][tokenId] != address(0)) revert BadInput();
        IERC721(collection).transferFrom(address(this), to, tokenId);
    }

    /// @dev without an owner nobody could help a holder or react to a bad collection
    function renounceOwnership() public view override onlyOwner {
        revert BadInput();
    }

    function _setFees(uint16 raffleBps, uint16 auctionBps, uint16 holderBps, address recipient, bool royaltiesOn_) private {
        if (raffleBps > MAX_FEE_BPS || auctionBps > MAX_FEE_BPS || holderBps > auctionBps || recipient == address(0) || recipient == address(this)) revert BadInput();
        raffleFeeBps = raffleBps;
        auctionFeeBps = auctionBps;
        holderFeeBps = holderBps;
        feeRecipient = recipient;
        royaltiesOn = royaltiesOn_;
        emit FeesSet(raffleBps, auctionBps, holderBps, recipient, royaltiesOn_);
    }

    function _setGate(address collection, uint16 min, address swap, address signer) private {
        gateCollection = collection;
        gateMin = min;
        gateSwap = swap;
        gateSigner = signer;
        emit GateSet(collection, min, swap, signer);
    }

    // ------------------------------------------------------------------ reading other contracts, never reverting

    function _ownerOf(address c, uint256 t) private view returns (address) {
        uint256 a = _readUint(c, abi.encodeCall(IERC721.ownerOf, (t)));
        return a > type(uint160).max ? address(0) : address(uint160(a));
    }

    function _readUint(address c, bytes memory data) private view returns (uint256 a) {
        assembly {
            mstore(0, 0)
            let ok := staticcall(gas(), c, add(data, 32), mload(data), 0, 32)
            if and(ok, gt(returndatasize(), 31)) { a := mload(0) }
        }
    }

    function _read2(address c, bytes memory data) private view returns (bool ok, uint256 a, uint256 b) {
        assembly {
            ok := staticcall(100000, c, add(data, 32), mload(data), 0, 64)
            ok := and(ok, gt(returndatasize(), 63))
            if ok {
                a := mload(0)
                b := mload(32)
            }
        }
    }
}
