from __future__ import annotations

import logging
import time
from binascii import hexlify
from embit import psbt, script, ec, bip32, hashes
from embit.base import EmbitError
from embit.descriptor import Descriptor
from embit.descriptor.errors import ArgumentError
from embit.networks import NETWORKS
from embit.psbt import PSBT, DerivationPath, InputScope, OutputScope
from embit.ec import PublicKey
from io import BytesIO
from typing import List

from seedsigner.models.seed import Seed
from seedsigner.models.wif import WIFKey
from seedsigner.models.settings import SettingsConstants
from seedsigner.models import taproot_tree

logger = logging.getLogger(__name__)

class OPCODES:
    OP_RETURN = 106

    # Opcodes 0x01-0x4b are themselves the number of bytes to push, so 75 is the largest
    # payload a direct push can carry.
    OP_PUSHDATA_MAX_DIRECT = 75
    OP_PUSHDATA1 = 76
    OP_PUSHDATA2 = 77
    OP_PUSHDATA4 = 78
    OP_16 = 96
    OP_CHECKLOCKTIMEVERIFY = 177
    OP_CHECKSEQUENCEVERIFY = 178


# Consensus ceiling on any single amount, in sats.
MAX_MONEY = 21_000_000 * 100_000_000

# Outputs below this are uneconomic to spend and are flagged for review.
DUST_THRESHOLD = 546

# How far above the highest index seen on the inputs a change output may sit
# before it is flagged. Every input is a utxo the wallet already found, so the
# highest index among them shows roughly how far its scanner has walked; change
# is normally issued at the next unused index. Overridable via
# SETTING__CHANGE_INDEX_LOOKAHEAD; 0 disables the check.
DEFAULT_CHANGE_INDEX_LOOKAHEAD = 100

# nLocktime values at or above this are unix timestamps rather than block heights.
LOCKTIME_TIMESTAMP_THRESHOLD = 500_000_000

# nSequence below this signals opt-in RBF (BIP-125).
RBF_SEQUENCE_CEILING = 0xFFFFFFFE

# A sequence of 0xffffffff is "final": it opts the input out of both BIP-125
# replaceability and BIP-68 relative timelocks, and leaves nLockTime unenforced.
SEQUENCE_FINAL = 0xFFFFFFFF

# BIP-68: bit 31 set disables the relative timelock; the low 16 bits carry the
# delay, in blocks or in 512-second units depending on bit 22.
SEQUENCE_LOCKTIME_DISABLE_FLAG = 1 << 31
SEQUENCE_LOCKTIME_MASK = 0x0000FFFF

# How far past the reference time a locktime must sit before it is treated as
# abusive rather than merely unusual. Legitimate long timelocks exist (vaults,
# inheritance), but the user who set one up knows about it.
FAR_FUTURE_LOCKTIME_SECONDS = 2 * 365 * 24 * 60 * 60

# The only sighash flags that commit to the whole transaction. SIGHASH_DEFAULT
# (0x00) is taproot's spelling of SIGHASH_ALL (BIP-341) and is valid only there.
SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01


class RiskWarning:
    """
    Conditions worth showing the user before they approve. Unlike RejectCode
    these do not block signing; they are surfaced for review.
    """

    HIGH_FEE = "HIGH_FEE"
    HIGH_FEE_RATE = "HIGH_FEE_RATE"
    DUST_OUTPUT = "DUST_OUTPUT"
    FUTURE_LOCKTIME = "FUTURE_LOCKTIME"
    LOCKTIME_FAR_FUTURE = "LOCKTIME_FAR_FUTURE"
    RELATIVE_TIMELOCK = "RELATIVE_TIMELOCK"

    # An output's own script contains OP_CHECKLOCKTIMEVERIFY or
    # OP_CHECKSEQUENCEVERIFY. Unlike the two locktime warnings above, which
    # delay *this* transaction, this locks the funds the output receives:
    # consensus rejects any spend of them until the condition is met. The
    # address alone never shows it.
    SCRIPT_TIMELOCK = "SCRIPT_TIMELOCK"

    RBF = "RBF"

    # A change output whose address index is more than CHANGE_ADDRESS_GAP_LIMIT (BIP-44's
    # 20) past the highest input index on its own account and branch
    # (_change_index_base), or more than CHANGE_ADDRESS_INDEX_WINDOW past the lowest one
    # in its account. RejectCode.CHANGE_INDEX_TOO_FAR refuses past the Change Gap Limit
    # setting, measured from the highest.
    CHANGE_ADDRESS_INDEX_BEYOND_WINDOW = "CHANGE_ADDRESS_INDEX_BEYOND_WINDOW"

    # Value sent to an OP_RETURN, which destroys it. Only reachable when the user
    # has set OP_RETURN Burn to Warn; otherwise RejectCode.NONZERO_OP_RETURN.
    OP_RETURN_BURN = "OP_RETURN_BURN"

    # Two or more inputs, and at least one segwit v0 input described only by a
    # witness_utxo, without the previous transaction that would prove its amount.
    # BIP-143 commits each signature to its own input's amount, but not to the
    # others'. So a coordinator can get this transaction signed twice, each time
    # understating a different input, and combine the two into a valid transaction
    # that pays far more fee than either review showed. Taproot (BIP-341) commits
    # to every input's amount and is not affected. A warning, not a refusal:
    # plenty of honest coordinators still omit the previous transaction.
    UNVERIFIED_INPUT_AMOUNTS = "UNVERIFIED_INPUT_AMOUNTS"

    # Single sig change that lands on one base path while another input of ours, in the
    # same account, sits at a different one. Whoever holds the account xpub can derive our
    # keys at any unhardened path below it, send a real coin to one, and spend it next to
    # the wallet's own coins, which makes that path look like one of ours to the change
    # rules. A wallet uses a single base path per account, whatever that path is, so a
    # custom setup is not flagged. See _flag_unusual_change_paths.
    UNUSUAL_CHANGE_PATH = "UNUSUAL_CHANGE_PATH"

    # The keys being spent belong to another network than the one in Settings, going by
    # the coin type in their derivation paths. Nothing in a bitcoin transaction names its
    # network, so the device would show a mainnet spend with testnet addresses.
    NETWORK_MISMATCH = "NETWORK_MISMATCH"

    # A taproot output claims a key of ours but can't be shown to be change, usually
    # because it commits to a script tree that differs from (or can't be compared with)
    # the inputs'. It is shown as a payment; this says why.
    UNVERIFIED_TAPROOT_OUTPUT = "UNVERIFIED_TAPROOT_OUTPUT"

    # Serious enough for a screen of their own (PSBTDireRiskWarningView), rather than a
    # line in the list of things to review. In the order they are shown.
    DIRE = (NETWORK_MISMATCH, UNUSUAL_CHANGE_PATH)

    # Recorded, but not worth interrupting the user for. Opt-in RBF is the
    # default in every modern coordinator; an interstitial on every ordinary
    # transaction just teaches people to click past the ones that matter.
    # Shown on the approval screen instead -- see PSBTFinalizeScreen.
    INFORMATIONAL = frozenset({RBF})


class RejectCode:
    """
    Why a psbt was refused. See `InvalidPSBTError`.

    These are the constructions with no innocent explanation -- a psbt is only
    built this way to make the review screens say something other than what the
    signature will actually authorise. Conditions that are merely unusual, and
    that an honest coordinator might legitimately produce, belong in
    `RiskWarning` instead, where they are shown but do not block.
    """

    MIXED_INPUTS = "MIXED_INPUTS"
    MISSING_UTXO = "MISSING_UTXO"
    NEGATIVE_FEE = "NEGATIVE_FEE"
    AMOUNT_OUT_OF_RANGE = "AMOUNT_OUT_OF_RANGE"
    INVALID_WITNESS_UTXO = "INVALID_WITNESS_UTXO"
    EXTRANEOUS_WITNESS_SCRIPT = "EXTRANEOUS_WITNESS_SCRIPT"
    UTXO_MISMATCH = "UTXO_MISMATCH"
    SCRIPT_HASH_MISMATCH = "SCRIPT_HASH_MISMATCH"

    # An input commits to a redeem or witness script (p2sh, p2wsh, or both for
    # nested segwit multisig) that the psbt did not supply. Unlike a script that
    # hashes to the wrong thing, an omission deceives no one, so it is graded as a
    # malformed psbt rather than an attack. Upstream's PSBTMissingInputScriptError.
    MISSING_INPUT_SCRIPT = "MISSING_INPUT_SCRIPT"

    # A redeem_script on an input whose scriptPubKey is not p2sh: it hashes to
    # nothing the input commits to, and could only distort how the parser reads
    # the wallet being spent from. Upstream's PSBTExtraneousInputScriptError, as
    # is EXTRANEOUS_WITNESS_SCRIPT.
    EXTRANEOUS_REDEEM_SCRIPT = "EXTRANEOUS_REDEEM_SCRIPT"

    # An OP_RETURN output whose script is not made of complete pushes: a push that
    # runs past the end of the script, or an opcode that is not a push at all.
    # Bitcoin Core treats such an output as nonstandard, and no display of its data
    # would be faithful. Upstream's PSBTMalformedOpReturnError.
    MALFORMED_OP_RETURN = "MALFORMED_OP_RETURN"
    UNREACHABLE_CHANGE_PATH = "UNREACHABLE_CHANGE_PATH"
    NONZERO_OP_RETURN = "NONZERO_OP_RETURN"
    UNSUPPORTED_SIGHASH = "UNSUPPORTED_SIGHASH"
    CHANGE_INDEX_TOO_FAR = "CHANGE_INDEX_TOO_FAR"
    UNSUPPORTED_PSBT_VERSION = "UNSUPPORTED_PSBT_VERSION"
    TX_MODIFIABLE = "TX_MODIFIABLE"
    UNDISPLAYABLE_OUTPUT = "UNDISPLAYABLE_OUTPUT"

    # Raised by psbt_framing on the raw bytes, before embit builds its model --
    # afterwards the evidence is gone.
    #
    # A field BIP-370 reserves for the other psbt version: a v2-only field (an
    # output's amount/script, an input's outpoint or sequence, a fallback locktime)
    # in a v0 psbt, or a global unsigned tx in a v2 one. The psbt then describes its
    # transaction twice, and embit silently takes the scopes' version, so what is
    # shown need not be what the coordinator broadcasts.
    WRONG_VERSION_FIELD = "WRONG_VERSION_FIELD"

    # Framing that two parsers can read differently: a non-minimal compact size, a
    # key given twice, or input/output maps that don't match the transaction's
    # counts.
    MALFORMED_ENCODING = "MALFORMED_ENCODING"

    # A transaction consensus would reject whatever it paid: no inputs, no
    # outputs, or the same outpoint spent twice. Whatever the screens showed for
    # it -- a spent-twice input counts its amount twice, into the fee -- would
    # describe a transaction that cannot exist.
    INVALID_TRANSACTION = "INVALID_TRANSACTION"

    # An output scope claims this seed's fingerprint on a key the seed does not
    # derive. This is not a psbt that merely fails to be ours. A fingerprint is
    # coordinator-supplied metadata, so this is a psbt asserting that a key
    # belongs to this seed when it does not. On an output that assertion is how a
    # fake change output is dressed up as the user's own, so it is treated as an
    # attack.
    #
    # Also raised for the mirror image: the claimed key really is ours, but the
    # output's script pays someone else. Proving the key is only half the claim;
    # the other half is that this output is locked to it.
    FORGED_OUTPUT_OWNERSHIP = "FORGED_OUTPUT_OWNERSHIP"

    # The same false claim, but on an input, where the threat picture inverts. A
    # forged input claim has no path to losing funds: it cannot produce a
    # signature (embit re-derives the real key and refuses on a mismatch), and it
    # cannot alter the amounts, the fee, or how outputs are classified. The likely
    # causes are instead a psbt assembled for a different wallet, a corrupted
    # entry, or a collaborative spend that happens to include a key whose 4-byte
    # fingerprint collides with ours (1 in 2^32 chance).
    #
    # The psbt still fails, deliberately, following embit's lead: sign_with raises
    # on this same condition and abandons the entire signing pass, so tolerating
    # the entry here would only defer the failure to a worse spot. Changing this
    # behavior, if desired, should happen in embit first. Until then the trade-off
    # is accepted: a collaborative-spend counterparty could grief such a
    # transaction into unsignability.
    FORGED_INPUT_OWNERSHIP = "FORGED_INPUT_OWNERSHIP"

    # A single-key output carries more than one derivation claim. One key can
    # only sit at one path, so the extras are either malformed or there to make
    # a checker that reads only the first entry pass over a false one.
    SURPLUS_DERIVATIONS = "SURPLUS_DERIVATIONS"

    # A scope declares both ecdsa and taproot derivations for this seed. No
    # wallet produces this; it exists to confuse which key form is checked.
    MIXED_DERIVATION_MAPS = "MIXED_DERIVATION_MAPS"

    # An output pays a key this seed derives, but the psbt attributes that key to
    # another wallet's fingerprint. No funds are lost -- the output really is ours --
    # but the psbt misdescribes its own outputs, and one that lies about ownership in
    # this direction cannot be trusted about anything else.
    MISLABELED_OUTPUT_OWNERSHIP = "MISLABELED_OUTPUT_OWNERSHIP"

    # A key's derivation entry and the global xpub that derives it name different
    # master fingerprints. Both are the coordinator's claims about the same key, so
    # one of them is wrong; nothing says which, so it is not graded as an attack.
    INCONSISTENT_FINGERPRINTS = "INCONSISTENT_FINGERPRINTS"

    # The selected seed holds no key that could sign any input. Alone among these
    # codes this is a mismatch rather than a refusal of the psbt: the usual cause
    # is the user picking the wrong seed. It is raised so the flow can say so up
    # front, instead of walking the user through reviewing and approving a
    # transaction that would then produce no signatures. The view layer keeps the
    # psbt and routes back to seed selection -- see REJECT_PRESENTATION.
    SEED_CANNOT_SIGN = "SEED_CANNOT_SIGN"

    # An input claims one of this seed's keys, the seed really does derive it, but the
    # script the input commits to does not use that key. A decoy: a genuine key of ours
    # attached to someone else's coin. Upstream's PSBTInputOwnershipContradictionError,
    # graded as an attack.
    INPUT_OWNERSHIP_CONTRADICTION = "INPUT_OWNERSHIP_CONTRADICTION"

    # A claim on this seed's master key itself (the empty path), or on an input a
    # one-level path: too short to hold a branch and an address index, so no wallet
    # spends or receives there. embit would still sign such an input. Upstream's
    # PSBTUnsupportedDerivationPathError.
    UNSUPPORTED_DERIVATION_PATH = "UNSUPPORTED_DERIVATION_PATH"

    # This seed could only sign an input through a taproot script path spend, which is
    # not supported yet. Upstream's PSBTUnsupportedScriptPathError.
    UNSUPPORTED_SCRIPT_PATH = "UNSUPPORTED_SCRIPT_PATH"

    # Single sig segwit v0 inputs of this seed's at more than one base path, at least
    # one of them described only by a witness_utxo. Such an input can be fabricated
    # (the coordinator's own coin dressed up as ours; BIP-143 signatures don't commit to
    # the other inputs), and the change rules trust the inputs' base paths, so a
    # fabricated one could license change at a path the wallet never scans. Upstream's
    # PSBTUnverifiableMixedInputBasePathsError.
    UNVERIFIABLE_MIXED_INPUT_PATHS = "UNVERIFIABLE_MIXED_INPUT_PATHS"

    # A multisig output holding this seed's key lists its keys out of BIP-67 order.
    # Only sortedmulti() wallets are supported, and the ordering changes the address.
    # Upstream's PSBTUnsortedMultisigKeysError.
    UNSORTED_MULTISIG_KEYS = "UNSORTED_MULTISIG_KEYS"

    # Raised by verify_multisig_descriptor, against the user's loaded descriptor rather
    # than the psbt itself:
    #   * not sortedmulti() with every key ending in /{0,1}/*;
    #   * does not derive an input this seed owns (the wrong, or a forged, descriptor);
    #   * matches the inputs but not a change output.
    # Upstream's PSBTUnsupportedMultisigDescriptorError, PSBTInputDescriptorMismatchError
    # and PSBTChangeDescriptorMismatchError.
    UNSUPPORTED_MULTISIG_DESCRIPTOR = "UNSUPPORTED_MULTISIG_DESCRIPTOR"
    INPUT_DESCRIPTOR_MISMATCH = "INPUT_DESCRIPTOR_MISMATCH"
    CHANGE_DESCRIPTOR_MISMATCH = "CHANGE_DESCRIPTOR_MISMATCH"


class InvalidPSBTError(Exception):
    """
    The psbt is well-formed enough for embit to parse, but SeedSigner refuses to
    present or sign it.

    Distinct from an unexpected exception: this is a decision, and the UI shows
    it to the user as a warning rather than as a crash.

    Constructing one with a code that upstream gives its own exception class returns an
    instance of that class instead (see _UPSTREAM_ERROR_CLASSES below). The fork still
    routes on `code`; the classes exist so that upstream's `except PSBTXxxError` and
    `pytest.raises(PSBTXxxError)` keep working across merges. Extra keyword arguments
    (upstream's `derivation_path`, `change_num`) become attributes.
    """

    def __new__(cls, *args, code: str = None, **details):
        if cls is InvalidPSBTError and code in _UPSTREAM_ERROR_CLASSES:
            cls = _UPSTREAM_ERROR_CLASSES[code]
        return super().__new__(cls)


    def __init__(self, message: str = "", code: str = None, **details):
        super().__init__(message)
        self.code = code if code is not None else getattr(type(self), "default_code", None)
        for name, value in details.items():
            setattr(self, name, value)



# Upstream's name for the base class.
PSBTVerificationError = InvalidPSBTError


def _upstream_error(name: str, doc: str, *bases):
    return type(name, bases or (InvalidPSBTError,), {"__doc__": doc})


# One class per upstream exception. A fork RejectCode maps onto exactly one concrete
# class below; where one fork code stands for two upstream classes, the concrete class
# inherits from both.
PSBTOutputOwnershipClaimError = _upstream_error("PSBTOutputOwnershipClaimError", "RejectCode.FORGED_OUTPUT_OWNERSHIP")
PSBTOutputOwnershipContradictionError = _upstream_error("PSBTOutputOwnershipContradictionError", "RejectCode.FORGED_OUTPUT_OWNERSHIP / MISLABELED_OUTPUT_OWNERSHIP")
PSBTInputOwnershipClaimError = _upstream_error("PSBTInputOwnershipClaimError", "RejectCode.FORGED_INPUT_OWNERSHIP")
PSBTInputOwnershipContradictionError = _upstream_error("PSBTInputOwnershipContradictionError", "RejectCode.INPUT_OWNERSHIP_CONTRADICTION")
PSBTSurplusDerivationPathsError = _upstream_error("PSBTSurplusDerivationPathsError", "RejectCode.SURPLUS_DERIVATIONS")
PSBTMixedDerivationPathTypesError = _upstream_error("PSBTMixedDerivationPathTypesError", "RejectCode.MIXED_DERIVATION_MAPS")
PSBTInputAmountVerificationError = _upstream_error("PSBTInputAmountVerificationError", "RejectCode.UTXO_MISMATCH / INVALID_WITNESS_UTXO")
PSBTMissingInputUtxoError = _upstream_error("PSBTMissingInputUtxoError", "RejectCode.MISSING_UTXO")
PSBTMalformedOpReturnError = _upstream_error("PSBTMalformedOpReturnError", "RejectCode.MALFORMED_OP_RETURN")
PSBTMissingInputScriptError = _upstream_error("PSBTMissingInputScriptError", "RejectCode.MISSING_INPUT_SCRIPT")
PSBTInputScriptMismatchError = _upstream_error("PSBTInputScriptMismatchError", "RejectCode.SCRIPT_HASH_MISMATCH")
PSBTExtraneousInputScriptError = _upstream_error("PSBTExtraneousInputScriptError", "RejectCode.EXTRANEOUS_REDEEM_SCRIPT / EXTRANEOUS_WITNESS_SCRIPT")
PSBTUnsupportedDerivationPathError = _upstream_error("PSBTUnsupportedDerivationPathError", "RejectCode.UNSUPPORTED_DERIVATION_PATH")
PSBTUnsupportedScriptPathError = _upstream_error("PSBTUnsupportedScriptPathError", "RejectCode.UNSUPPORTED_SCRIPT_PATH")
PSBTChangeDerivationPathError = _upstream_error("PSBTChangeDerivationPathError", "RejectCode.UNREACHABLE_CHANGE_PATH; carries derivation_path")
PSBTUnsortedMultisigKeysError = _upstream_error("PSBTUnsortedMultisigKeysError", "RejectCode.UNSORTED_MULTISIG_KEYS")
PSBTUnverifiableMixedInputBasePathsError = _upstream_error("PSBTUnverifiableMixedInputBasePathsError", "RejectCode.UNVERIFIABLE_MIXED_INPUT_PATHS")
PSBTSeedCannotSignError = _upstream_error("PSBTSeedCannotSignError", "RejectCode.SEED_CANNOT_SIGN")
PSBTNegativeFeeError = _upstream_error("PSBTNegativeFeeError", "RejectCode.NEGATIVE_FEE")
PSBTUnsupportedMultisigDescriptorError = _upstream_error("PSBTUnsupportedMultisigDescriptorError", "RejectCode.UNSUPPORTED_MULTISIG_DESCRIPTOR")
PSBTInputDescriptorMismatchError = _upstream_error("PSBTInputDescriptorMismatchError", "RejectCode.INPUT_DESCRIPTOR_MISMATCH")
PSBTChangeDescriptorMismatchError = _upstream_error("PSBTChangeDescriptorMismatchError", "RejectCode.CHANGE_DESCRIPTOR_MISMATCH; carries change_num")

_UPSTREAM_ERROR_CLASSES = {
    RejectCode.FORGED_OUTPUT_OWNERSHIP: _upstream_error(
        "PSBTForgedOutputOwnershipError", "Upstream's claim and contradiction errors in one fork code.",
        PSBTOutputOwnershipClaimError, PSBTOutputOwnershipContradictionError),
    RejectCode.MISLABELED_OUTPUT_OWNERSHIP: PSBTOutputOwnershipContradictionError,
    RejectCode.FORGED_INPUT_OWNERSHIP: PSBTInputOwnershipClaimError,
    RejectCode.INPUT_OWNERSHIP_CONTRADICTION: PSBTInputOwnershipContradictionError,
    RejectCode.SURPLUS_DERIVATIONS: PSBTSurplusDerivationPathsError,
    RejectCode.MIXED_DERIVATION_MAPS: PSBTMixedDerivationPathTypesError,
    RejectCode.UTXO_MISMATCH: PSBTInputAmountVerificationError,
    RejectCode.INVALID_WITNESS_UTXO: PSBTInputAmountVerificationError,
    RejectCode.MISSING_UTXO: PSBTMissingInputUtxoError,
    RejectCode.MALFORMED_OP_RETURN: PSBTMalformedOpReturnError,
    RejectCode.MISSING_INPUT_SCRIPT: PSBTMissingInputScriptError,
    RejectCode.SCRIPT_HASH_MISMATCH: PSBTInputScriptMismatchError,
    RejectCode.EXTRANEOUS_REDEEM_SCRIPT: PSBTExtraneousInputScriptError,
    RejectCode.EXTRANEOUS_WITNESS_SCRIPT: PSBTExtraneousInputScriptError,
    RejectCode.UNSUPPORTED_DERIVATION_PATH: PSBTUnsupportedDerivationPathError,
    RejectCode.UNSUPPORTED_SCRIPT_PATH: PSBTUnsupportedScriptPathError,
    RejectCode.UNREACHABLE_CHANGE_PATH: PSBTChangeDerivationPathError,
    RejectCode.UNSORTED_MULTISIG_KEYS: PSBTUnsortedMultisigKeysError,
    RejectCode.UNVERIFIABLE_MIXED_INPUT_PATHS: PSBTUnverifiableMixedInputBasePathsError,
    RejectCode.SEED_CANNOT_SIGN: PSBTSeedCannotSignError,
    RejectCode.NEGATIVE_FEE: PSBTNegativeFeeError,
    RejectCode.UNSUPPORTED_MULTISIG_DESCRIPTOR: PSBTUnsupportedMultisigDescriptorError,
    RejectCode.INPUT_DESCRIPTOR_MISMATCH: PSBTInputDescriptorMismatchError,
    RejectCode.CHANGE_DESCRIPTOR_MISMATCH: PSBTChangeDescriptorMismatchError,
}

# A class constructed directly, upstream style (PSBTNegativeFeeError()), still carries
# its code.
for _code, _cls in _UPSTREAM_ERROR_CLASSES.items():
    if getattr(_cls, "default_code", None) is None:
        _cls.default_code = _code
del _code, _cls
PSBTOutputOwnershipClaimError.default_code = RejectCode.FORGED_OUTPUT_OWNERSHIP



class PSBTUnresolvedCosigners(Exception):
    """
    A multisig script's cosigners could not be traced back to the psbt's global xpubs.
    Both are optional psbt fields, so this is never grounds to refuse the psbt; the
    policy just carries no cosigners. See _get_valid_cosigners.
    """
    pass



class PSBTMixedPathScript(Exception):
    """
    A multisig script's keys sit at different branches or address indices. No standard
    wallet derives such a script, so its cosigners are withheld. See
    _get_valid_cosigners.
    """
    pass



class PSBTParser():
    """
    Reads a psbt on behalf of one seed and works out everything the signing flow shows the
    user before they approve: the wallet policy (script type, plus m-of-n and the
    cosigners for multisig), the amount coming in, what is being spent, what comes back as
    change, the fee, where the spend is going, and any OP_RETURN payload.

    Constructing it with a seed parses immediately; see parse() for what that establishes
    in what order and which psbts it turns away.

    The parse fully processes the psbt, validates what it can, then stores the organized
    results in the instance attributes (spend_amount, fee_amount, destination_addresses,
    etc.). Note that change_data and change_amount cover EVERY output coming back to this
    seed, including self-transfers to a receive address. The view layer tells the two
    apart by the branch index in the derivation path.

    A psbt is written by an untrusted coordinator. The metadata it carries about keys
    (fingerprints, derivation paths, xpubs) is a claim, not a fact. The onus is on us to
    verify by re-deriving from the signing seed. For multisig, verification depends on the
    user providing a "known good" descriptor (i.e. can be trusted) from which we can
    verify the outputs by deriving from the cosigners' xpubs.

    This class makes the difference visible in its own names:

      claimed_...   coordinator-supplied metadata (fingerprints, derivation paths, xpubs).
                    Safe to read and display; never safe to make a decision on.
      verified_...  a fact this device proved by re-deriving from the signing seed and
                    matching real key material. Only assigned by code that performed that
                    derivation.

    Invariant: no verified_ value is ever assigned from a claimed_ value without an
    intervening re-derivation from self.root or from a user-supplied "known good"
    descriptor.

    The invariant is enforced, not merely documented: a claim that cannot be turned
    into a fact is refused rather than displayed. See RejectCode for the specific
    constructions that have no honest explanation, and RiskWarning for the ones that
    do and are surfaced for review instead.
    """

    # Upper bound on how many levels of derivation a single parse will cache. 1000 is
    # just slightly under a 3-of-5 multisig consolidating 200 inputs, which costs roughly
    # 650 kilobytes. A psbt that needs more levels than that still parses correctly; it
    # just stops getting cache hits once the cache is full.
    MAX_CACHED_DERIVATIONS = 1000

    # Warn when the fee exceeds this percentage of what is being sent (outputs other than
    # change). TODO: Possibly make this configurable via settings.
    HIGH_FEES_WARNING_THRESHOLD = 25

    # BIP-44's address gap limit: a wallet stops scanning a branch after this many
    # consecutive unused addresses. Change more than this past _change_index_base is
    # flagged (RiskWarning.CHANGE_ADDRESS_INDEX_BEYOND_WINDOW); past the Change Gap Limit
    # setting (default 100) it is refused (RejectCode.CHANGE_INDEX_TOO_FAR).
    CHANGE_ADDRESS_GAP_LIMIT = 20

    # Upstream's window, kept as a second trigger for the same flag. The gap limit is
    # measured from the highest input index on the change branch, which an added input at
    # a high index raises (a fabricated segwit v0 one, or a real coin sent to that
    # address). Measured from the lowest input index in the account, this can only be
    # lowered by adding inputs.
    CHANGE_ADDRESS_INDEX_WINDOW = 10_000

    SINGLE_SIG_POLICY_TYPES = ("p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr")

    # Purposes whose second path level is a SLIP-44 coin type (BIP-44, 48, 49, 84, 86, 87)
    COIN_TYPE_PURPOSES = (44, 48, 49, 84, 86, 87)



    def __init__(
        self,
        p: PSBT,
        seed: Seed | WIFKey | None = None,
        *,
        root: bip32.HDKey | None = None,
        root_path: list[int] | None = None,
        master_fingerprint: bytes | None = None,
        network: str = SettingsConstants.MAINNET,
        change_index_lookahead: int | None = None,
        reference_time: int | None = None,
        max_fee_rate: float | None = None,
        block_anchor: tuple[int, int] | None = None,
        multisig_descriptor: Descriptor | None = None,
        allow_op_return_burn: bool | None = None,
    ):
        self.psbt: PSBT = p
        self.seed = seed
        self.network = network
        self.root = root
        self.root_path = root_path or []
        self.root_path_str = bip32.path_to_str(self.root_path) if self.root_path else "m"
        self.master_fingerprint = master_fingerprint
        # Best available estimate of "now", and the (height, unix_time) pair used
        # to date a block-height locktime. Both are optional; without them the
        # far-future check simply does not run. See _check_far_future_locktime.
        self.reference_time = reference_time
        self.block_anchor = block_anchor

        # A user-loaded, known-good multisig descriptor. Without one, multisig change
        # can only be identified when the psbt's global xpubs tie every cosigner key
        # back to the inputs' wallet; see _parse_outputs.
        self.multisig_descriptor = multisig_descriptor

        # Output indexes that look like multisig change (same script shape, our key
        # among the cosigners) but that nothing could tie to the inputs' wallet. They
        # are presented as payments until a descriptor identifies them.
        self.unidentified_change_outputs: list[int] = []

        # Output indexes behind RiskWarning.UNVERIFIED_TAPROOT_OUTPUT
        self.unverified_taproot_outputs: list[int] = []

        # Behind RiskWarning.UNUSUAL_CHANGE_PATH: (change path, base path of another input
        # of ours in the same account), one per change output that is flagged.
        self.unusual_change_paths: list[tuple[list[int], list[int]]] = []

        # The loaded descriptor once it has been shown to derive this seed's inputs
        # (and, after the outputs are read, every change output). Only then may it
        # identify change. See verify_multisig_descriptor.
        self.verified_multisig_descriptor: Descriptor | None = None
        self._trusted_descriptor: Descriptor | None = None

        self.change_index_lookahead = (
            change_index_lookahead
            if change_index_lookahead is not None
            else PSBTParser._configured_change_index_lookahead()
        )

        self.policy = None
        self.spend_amount = 0
        self.change_amount = 0
        self.change_data = []
        self.fee_amount = 0
        # Only ever the total of inputs that passed _validate_input.
        self.verified_input_amount = 0
        self.num_inputs = 0
        self.verified_input_prefixes: set = set()
        self.verified_max_input_index: int = -1
        # The largest verified, non-hardened input address index for each (base path,
        # branch): what change is measured against (_change_index_base).
        self.verified_max_input_index_by_branch: dict[tuple, int] = {}
        # The smallest one for each base path, either branch
        self.verified_min_input_index_by_base: dict[tuple, int] = {}
        # (fingerprint, account prefix) for every key the inputs' multisig scripts
        # commit to, cosigners included. What a cosigner's key on a change output
        # is measured against; see _is_reachable_cosigner_derivation. Also what
        # has_nonstandard_key_paths is decided from.
        self.input_key_origins: set = set()
        # How far a multisig's cosigner paths stray from one standard scheme: None,
        # KEY_PATHS__MIXED_ACCOUNTS or KEY_PATHS__NONSTANDARD. Not a refusal: the
        # view asks for the wallet descriptor, per the user's
        # SETTING__MULTISIG_KEY_PATHS. See _check_key_origins.
        self.key_path_irregularity: str | None = None
        # Whether the loaded descriptor accounts for every input, which settles any
        # doubt has_nonstandard_key_paths raises.
        self.inputs_match_descriptor: bool = False
        # Set by the view once the user chooses to continue past that warning.
        self.key_paths_acknowledged: bool = False
        self.can_verify_derivations: bool = False
        self.destination_addresses = []
        self.destination_amounts = []
        # One entry per OP_RETURN output, in output order: the payload, and the value
        # attached to it (destroyed). Upstream's names.
        self.op_return_data: list[bytes] = []
        self.op_return_amounts: list[int] = []
        self.op_return_amount: int = 0
        # Non-fatal findings for the user to review (RiskWarning).
        self.risk_warnings: set[str] = set()
        # Fee rate in sat/vB, computed during the parse from an estimated vsize.
        self.fee_rate: float = 0.0
        self.max_fee_rate = (
            max_fee_rate if max_fee_rate is not None
            else PSBTParser._configured_max_fee_rate()
        )
        # Whether nLockTime is actually enforced (needs a non-final input), and
        # its raw value. Shown on the approval screen: the device has no RTC, so
        # the wall-clock comparison below cannot be relied on to judge whether a
        # locktime is "far" in the future, and a block-height locktime cannot be
        # judged at all without a chain tip. Stating it lets the user decide.
        self.locktime_is_enforced: bool = False
        self.locktime: int = 0

        # Whether value sent to an OP_RETURN is shown as a warning (proof-of-burn
        # is a real, if rare, use) rather than refused. SETTING__OP_RETURN_BURN.
        self.allow_op_return_burn = (
            allow_op_return_burn
            if allow_op_return_burn is not None
            else PSBTParser._configured_allow_op_return_burn()
        )

        # Whether the fee is high relative to what is being sent; see has_high_fee().
        # Computed once at the end of parse() so the views can read it without each
        # re-walking the outputs.
        self.is_high_fee: bool = False

        # Indexed alongside psbt.inputs / psbt.outputs. Each entry lists every derivation
        # path the seed genuinely owns in that scope, in the order the psbt lists them
        # (empty where it owns nothing). Determined in _verify_claimed_derivation_paths.
        # Left empty when there is no BIP32 tree to verify against (WIF / BIP38 signing)
        # -- see can_verify_derivations.
        self.verified_input_derivation_paths: List[List[DerivationPath]] = []
        self.verified_output_derivation_paths: List[List[DerivationPath]] = []

        # Findings milder than an attack, held until the checks that could find an
        # attack have run (upstream's held findings). Raising the first problem met
        # would let a psbt bury a real attack under a deliberate minor defect, turning
        # "Likely an Attack!" into "Transaction Problem". A held input or output is
        # treated as carrying no claims on this seed (a held output counts as a spend).
        self.held_input_findings: List[InvalidPSBTError] = []
        self.held_output_findings: List[InvalidPSBTError] = []
        self.held_output_indices: List[int] = []

        if self.seed is not None or self.root is not None:
            self.parse()


    @staticmethod
    def _configured_allow_op_return_burn() -> bool:
        """The user's OP_RETURN Burn setting, or refusal if settings aren't available."""
        try:
            from seedsigner.models.settings import Settings
            return Settings.get_instance().get_value(
                SettingsConstants.SETTING__OP_RETURN_BURN
            ) == SettingsConstants.OP_RETURN_BURN__WARN
        except Exception as e:
            logger.debug("Falling back to refusing OP_RETURN burns: %s", e)
            return False


    @staticmethod
    def _configured_change_index_lookahead() -> int:
        """
        The user's Change Gap Limit, or the default if settings aren't available
        (the parser is usable standalone, e.g. from tests and scripts).
        """
        try:
            from seedsigner.models.settings import Settings
            return Settings.get_instance().get_value(
                SettingsConstants.SETTING__CHANGE_INDEX_LOOKAHEAD
            )
        except Exception as e:
            logger.debug("Falling back to the default change gap limit: %s", e)
            return DEFAULT_CHANGE_INDEX_LOOKAHEAD


    def get_change_data(self, change_num: int) -> dict:
        if change_num < len(self.change_data):
            return self.change_data[change_num]


    @property
    def num_change_outputs(self):
        return len(self.change_data)


    @property
    def is_multisig(self):
        """
            Multisig psbts will have "m" and "n" defined in policy
        """
        return isinstance(self.policy, dict) and "m" in self.policy


    @property
    def num_destinations(self):
        return len(self.destination_addresses)


    @property
    def num_op_returns(self) -> int:
        return len(self.op_return_data)


    @property
    def are_cosigners_resolved(self) -> bool:
        """
        Multisig psbts whose input keys all trace back to the global xpubs carry
        "cosigners" in their policy.
        """
        return isinstance(self.policy, dict) and "cosigners" in self.policy


    def _set_root(self):
        if self.seed is not None:
            if isinstance(self.seed, WIFKey):
                # root is a simple private key
                self.root = self.seed.privkey
            else:
                self.root = self.seed.get_root(self.network)
        elif self.root is None:
            raise RuntimeError("No seed or root key available")


    def parse(self):
        """
        Establishes, in order:

          0. _validate_psbt_version / _check_tx_modifiable / _assert_v2_complete /
             _check_tx_structure: the psbt must be one whose bytes can only mean one
             transaction, and one consensus could accept, before any of its claims are
             worth reading. See RejectCode.

          1. _fill_missing_fingerprints: backfills all-zero fingerprints, but only for
             scopes the seed provably derives.

          2. _verify_claimed_derivation_paths: each input and output scope that claims to
             be controlled by the seed is verified. Raises InvalidPSBTError with
             RejectCode.FORGED_[INPUT|OUTPUT]_OWNERSHIP if a claimed scope fails
             verification. The claims that survive are then checked for shape
             (_verify_claim_shapes: SURPLUS_DERIVATIONS, MIXED_DERIVATION_MAPS) and,
             on outputs, against the script they sit on
             (_verify_output_claims_match_scripts: FORGED_OUTPUT_OWNERSHIP).

          3. _reject_if_seed_cannot_sign: raises RejectCode.SEED_CANNOT_SIGN if none of
             the inputs can be signed by the seed. A mismatch rather than an attack,
             caught here so the flow can say so before showing a transaction.

             Steps 2 and 3 need a BIP32 tree to derive against, so both are skipped when
             there is none -- WIF / BIP38 signing, or a seedless multisig pre-parse. See
             can_verify_derivations.

          4. _parse_inputs: every input must resolve to the same policy, otherwise
             RejectCode.MIXED_INPUTS. Each input is also structurally validated here
             (RejectCode.MISSING_UTXO, UNSUPPORTED_SIGHASH, and the rest): its declared
             amount must be proven (a non_witness_utxo that hashes to its txid) or
             committed to by its sighash, and it must supply exactly the redeem/witness
             scripts its scriptPubKey commits to. Only then is it totaled into
             verified_input_amount.

             A policy is one of:
               - single-sig: the script type alone. Says nothing about keys.
               - multisig, cosigners resolved: script type, m-of-n, and the cosigner
                 xpubs that every key in the script was traced back to.
               - multisig, cosigners unresolved: script type and m-of-n only.
                 _get_policy doesn't propagate cosigner errors, so two such policies match
                 without anything having tied them to the same keys. TODO: don't let a
                 policy with no cosigner information pass as a match.

          5. _parse_outputs: organizes the output data (amounts, destination_addresses,
             etc.) and verifies the ownership of the outputs that come back to this seed
             via:
             - single-sig: Rebuild the output script from the seed and match it against
               the committed scriptPubKey.
             - multisig: Match each of the seed's verified keys against the pubkeys in
               the script the output commits to.
             Every change_data entry after this point will carry a derivation path that
             our seed provably owns.

        Optimization via child_key_derivation_cache:
        Parsing traverses a derivation path down to an individual address one level at a
        time, over and over, and where that traversal begins depends on the wallet.

        Single-sig traverses the full path down from our own master key, on every OUTPUT
        the PSBT claims is ours.

        Multisig instead traverses just the last two levels down from each cosigner's
        account xpub, once per cosigner, on every INPUT and on every OUTPUT carrying the
        multisig script.

        Deriving each level costs a hash and an elliptic curve operation, and these
        traversals overlap heavily: everything in one account shares the same opening
        levels, differing only in the address at the end.

        So every level derived during this parse is kept in a cache and reused. See
        _derive_with_cache_via_indices.

        Note that the cache is only useful within a single parse so it is not preserved.
        """
        if self.psbt is None:
            logger.info(f"self.psbt is None!!")
            return False

        self._validate_psbt_version()
        self._check_tx_modifiable()
        self._assert_v2_complete()
        self._check_tx_structure()

        if self.seed is not None and self.root is None:
            self._set_root()

        # A derivable BIP32 root is what makes verification possible at all. Without
        # one -- WIF/BIP38 signing, or a seedless multisig pre-parse -- no evidence can
        # be gathered and none is expected. Established here rather than in
        # _parse_inputs because the ownership scan below needs it first.
        self.can_verify_derivations = self.root is not None and hasattr(self.root, "derive")

        child_key_derivation_cache = {}

        # Try to fix missing fingerprints before parsing
        self._fill_missing_fingerprints(child_key_derivation_cache)

        # Work out what this seed actually owns before anything below reads the psbt's
        # claims about it.
        self._verify_claimed_derivation_paths(child_key_derivation_cache)
        self._verify_claim_shapes()
        self._verify_output_claims_match_scripts()
        self._reject_mislabeled_outputs(child_key_derivation_cache)

        rt = self._parse_inputs(child_key_derivation_cache)
        if rt == False:
            return False

        # Again, now that _parse_inputs has dropped every claim whose key the input's
        # committed script does not use (a taproot internal key claimed without the
        # merkle root to rebuild its tweak, say). What is left is what can sign.
        self._reject_if_seed_cannot_sign()

        if self.root is None and self.seed is None and not self.is_multisig:
            raise RuntimeError("No seed or root key available")

        # A loaded descriptor may only identify change once it is shown to describe the
        # wallet being spent from: a forged one (this seed's key plus the attacker's
        # cosigners) derives the attacker's lookalike change just as well, but not our
        # genuine inputs. See verify_multisig_descriptor.
        self._trusted_descriptor = self._descriptor_if_it_owns_inputs(self.multisig_descriptor)

        rt = self._parse_outputs(child_key_derivation_cache)
        if rt == False:
            return False

        if self.held_input_findings:
            # Nothing found so far outranks it. The change path rules measure against
            # our inputs, and a held input's claims were set aside, so they were not
            # applied (see _parse_outputs); report the input finding instead.
            raise self.held_input_findings[0]

        self._evaluate_input_base_paths()

        if self.held_output_findings:
            raise self.held_output_findings[0]

        if self._trusted_descriptor is not None:
            # Every change output must be the descriptor's too, or the descriptor
            # verification the user is relying on has not happened.
            self._verify_change_against_descriptor(self._trusted_descriptor)
            self.verified_multisig_descriptor = self._trusted_descriptor

        self._check_key_origins()
        self._flag_unusual_change_paths()
        self._flag_network_mismatch()

        # Last, so that a more serious finding about this seed's own keys is the
        # one reported.
        self._reject_inconsistent_fingerprints(child_key_derivation_cache)

        # Every total is known now, so settle this once rather than per view.
        self.is_high_fee = self.has_high_fee()
        if self.is_high_fee:
            self.risk_warnings.add(RiskWarning.HIGH_FEE)

        return True


    @staticmethod
    def _is_witness_program(script_pubkey) -> bool:
        """
        A witness program per BIP-141: a single version byte (OP_0, or OP_1
        through OP_16) followed by a 2-40 byte push.

        Tested structurally rather than against a list of known script types, so
        that a future witness version isn't mistaken for a fabricated prevout.
        """
        data = script_pubkey.data
        if len(data) < 4 or len(data) > 42:
            return False
        version_byte = data[0]
        if version_byte != 0x00 and not (0x51 <= version_byte <= 0x60):
            return False
        push_len = data[1]
        return 2 <= push_len <= 40 and push_len == len(data) - 2


    def _check_fee_rate(self):
        """
        Flag a fee that is extortionate *per byte*, which the share-of-inputs
        check cannot see.

        The two miss opposite things. A 9%-of-inputs fee on a large consolidation
        stays under the relative threshold while burning a fortune; a modest
        absolute fee on a tiny transaction can be a wild rate. Both are worth a
        look, so both are checked.

        The threshold is a setting because fee rates move by orders of magnitude
        between quiet periods and congestion -- see
        SettingsConstants.ALL_MAX_FEE_RATES. Warning only: paying a high rate is
        sometimes exactly what the user intends.
        """
        if self.fee_amount <= 0:
            return

        threshold = self.max_fee_rate
        if not threshold or threshold <= 0:
            # 0 means the user turned the check off.
            return

        try:
            vsize = self.estimate_vsize()
        except Exception as e:
            # An estimate we cannot compute must not take the parse down with it.
            logger.debug("Could not estimate vsize: %s", e)
            return

        if vsize <= 0:
            return

        self.fee_rate = self.fee_amount / vsize
        if self.fee_rate >= threshold:
            self.risk_warnings.add(RiskWarning.HIGH_FEE_RATE)


    @staticmethod
    def _configured_max_fee_rate() -> float:
        """
        The user's Max Fee Rate in sat/vB, resolving AUTO against
        resources/latest-block.json. 0 means the check is off.
        """
        from seedsigner.models.settings_definition import SettingsConstants as SC

        try:
            from seedsigner.models.settings import Settings
            configured = Settings.get_instance().get_value(SC.SETTING__MAX_FEE_RATE)
        except Exception as e:
            logger.debug("Falling back to the default max fee rate: %s", e)
            configured = SC.DEFAULT_MAX_FEE_RATE

        if configured != SC.MAX_FEE_RATE__AUTO:
            return configured

        try:
            from seedsigner.controller import Controller
            rate = Controller.RECENT_MAX_FEE_RATE
            if rate and rate > 0:
                return rate
        except Exception as e:
            logger.debug("No recent fee-rate anchor available: %s", e)

        return SC.FALLBACK_MAX_FEE_RATE


    def _check_far_future_locktime(self, locktime: int):
        """
        Flag a locktime sitting years beyond when this psbt was created.

        The device has no RTC, so it cannot ask what today is. When a psbt is
        loaded from microSD its file mtime is a usable stand-in: it was written by
        a machine that did have a clock. `reference_time` carries that; it is None
        for QR-delivered psbts, where no such hint exists.

        SECURITY PROPERTY: this may only ever *raise* a warning, never suppress
        one. A file mtime is attacker-influenceable -- whoever wrote the file
        chose it -- so a forged mtime can hide a long lock. That is acceptable
        precisely because the fallback is the existing behaviour: the locktime is
        still stated on the approval screen either way. An attacker who forges the
        mtime buys back the status quo and nothing more. What they must never be
        able to do is use it to turn a warning off, which is why nothing here
        clears a warning and why an implausible reference is discarded rather than
        trusted.
        """
        if not self.locktime_is_enforced or not locktime:
            return
        if not self.reference_time or self.reference_time <= 0:
            return

        if locktime >= LOCKTIME_TIMESTAMP_THRESHOLD:
            locktime_as_time = locktime
        else:
            # A block height means nothing without something to date it against.
            if not self.block_anchor:
                return
            anchor_height, anchor_time = self.block_anchor
            if anchor_height <= 0 or anchor_time <= 0:
                return
            locktime_as_time = anchor_time + (locktime - anchor_height) * 600

        if locktime_as_time - self.reference_time >= FAR_FUTURE_LOCKTIME_SECONDS:
            self.risk_warnings.add(RiskWarning.LOCKTIME_FAR_FUTURE)


    @staticmethod
    def _estimate_input_vsize(inp: InputScope) -> float:
        """
        Virtual size this input will occupy once signed, in vbytes.

        The psbt is unsigned, so the signature is not there to measure. Its size
        is however almost entirely determined by the script type, and the parts
        that vary (low-S DER encoding is 71 or 72 bytes) vary by a byte or two --
        irrelevant at the resolution a "is this fee rate absurd" check needs.

        Witness data is quarter-weight, hence the /4 terms.
        """
        # outpoint (36) + scriptSig length varint (1) + sequence (4)
        vsize = 41.0

        utxo = inp.witness_utxo
        if utxo is None and inp.non_witness_utxo is not None:
            utxo = inp.non_witness_utxo.vout[inp.vout]
        if utxo is None:
            return vsize

        script_type = utxo.script_pubkey.script_type()

        # A signature is 71-72 bytes DER + 1 sighash byte; assume the larger.
        SIG = 72
        PUBKEY = 33

        if script_type == "p2wpkh":
            # witness: count + sig + pubkey
            return vsize + (1 + (1 + SIG) + (1 + PUBKEY)) / 4

        if script_type == "p2tr":
            # BIP-341 key-path: count + 64-byte schnorr signature
            return vsize + (1 + (1 + 64)) / 4

        if script_type == "p2wsh":
            m, n = PSBTParser._multisig_m_n(inp.witness_script)
            if m is None:
                # Unknown script: assume a single signature plus the script.
                script_len = len(inp.witness_script.data) if inp.witness_script else 34
                return vsize + (1 + (1 + SIG) + (1 + script_len)) / 4
            script_len = len(inp.witness_script.data)
            # count + OP_0 dummy + m signatures + the witness script
            witness = 1 + 1 + m * (1 + SIG) + (1 + script_len)
            return vsize + witness / 4

        if script_type == "p2sh":
            redeem = inp.redeem_script
            if redeem is not None and PSBTParser._is_witness_program(redeem):
                # p2sh-wrapped segwit: the redeem script sits in scriptSig at
                # full weight, the signature stays in the witness.
                vsize += 1 + len(redeem.data)
                if len(redeem.data) == 22:  # p2sh-p2wpkh
                    return vsize + (1 + (1 + SIG) + (1 + PUBKEY)) / 4
                m, _n = PSBTParser._multisig_m_n(inp.witness_script)
                m = m or 1
                script_len = len(inp.witness_script.data) if inp.witness_script else 34
                return vsize + (1 + 1 + m * (1 + SIG) + (1 + script_len)) / 4

            # Legacy p2sh multisig: everything is in scriptSig, full weight.
            m, _n = PSBTParser._multisig_m_n(redeem)
            m = m or 1
            script_len = len(redeem.data) if redeem else 34
            return vsize + 1 + m * (1 + SIG) + (1 + script_len)

        if script_type == "p2pkh":
            # scriptSig: sig + pubkey, all at full weight
            return vsize + (1 + SIG) + (1 + PUBKEY)

        # Unknown: a single-signature spend is the least-bad guess.
        return vsize + (1 + SIG) + (1 + PUBKEY)


    @staticmethod
    def _multisig_m_n(script) -> tuple:
        """(m, n) for a bare multisig script, or (None, None)."""
        if script is None:
            return (None, None)
        try:
            m, n, _pubkeys = PSBTParser._parse_multisig(script)
            return (m, n)
        except Exception:
            return (None, None)


    def estimate_vsize(self) -> float:
        """
        Virtual size of the finished transaction, in vbytes.

        Needed because a fee is only interpretable as a rate. 50,000 sats is
        nothing on a 200-input consolidation and extortionate on a 1-in 2-out
        payment, and the absolute-fee check (fee as a share of inputs) cannot
        tell those apart.
        """
        tx = self.psbt.tx

        # version (4) + locktime (4) + the two count varints
        vsize = 8.0
        vsize += PSBTParser._varint_size(len(tx.vin))
        vsize += PSBTParser._varint_size(len(tx.vout))

        has_witness = any(
            PSBTParser._is_witness_program(
                (inp.witness_utxo or (inp.non_witness_utxo.vout[inp.vout]
                                      if inp.non_witness_utxo else None)).script_pubkey
            )
            if (inp.witness_utxo or inp.non_witness_utxo) else False
            for inp in self.psbt.inputs
        )
        if has_witness:
            # segwit marker + flag, 2 weight units
            vsize += 0.5

        for inp in self.psbt.inputs:
            vsize += PSBTParser._estimate_input_vsize(inp)

        for vout in tx.vout:
            # amount (8) + scriptPubKey length varint + the script
            script_len = len(vout.script_pubkey.data)
            vsize += 8 + PSBTParser._varint_size(script_len) + script_len

        return vsize


    @staticmethod
    def _varint_size(n: int) -> int:
        if n < 0xFD:
            return 1
        if n <= 0xFFFF:
            return 3
        if n <= 0xFFFFFFFF:
            return 5
        return 9


    def _validate_psbt_version(self):
        """
        Refuse a psbt that declares a format we do not implement.

        BIP-174 defines version 0 (the field may be absent, which means 0) and
        BIP-370 defines version 2; both are supported here. Any other value is a
        future or unknown format whose fields we would misread, so it is refused
        rather than guessed at.

        A v2 psbt has no PSBT_GLOBAL_UNSIGNED_TX -- inputs and outputs carry their
        own fields (PSBT_IN_PREVIOUS_TXID, PSBT_OUT_AMOUNT, ...). Two further checks
        apply to v2 specifically: _check_tx_modifiable refuses a transaction a
        coordinator may still change after we sign, and _assert_v2_complete refuses
        one whose mandatory per-input/per-output fields are missing.
        """
        version = getattr(self.psbt, "version", None)

        # Absent is v0 by definition. embit surfaces that as either None or 0
        # depending on whether the field was written out explicitly.
        if version in (None, 0, 2):
            return

        raise InvalidPSBTError(
            f"PSBT version {version} is not supported.",
            code=RejectCode.UNSUPPORTED_PSBT_VERSION,
        )


    def _check_tx_modifiable(self):
        """
        Refuse a v2 psbt whose transaction may still be modified after signing.

        BIP-370 PSBT_GLOBAL_TX_MODIFIABLE (key 0x06) is a one-byte flag field: bit 0
        allows adding or removing inputs, bit 1 outputs. A nonzero value means the
        coordinator can change what we are about to sign -- add an output that steals
        our coins, drop the destination, and so on -- after we have approved exactly
        what the screen showed. That voids the review entirely, so it is a refusal
        rather than a warning.

        embit does not parse this key into a named field (it lands in psbt.unknown),
        so it must be inspected explicitly. Absent means final: BIP-370 treats a
        missing TX_MODIFIABLE as 0x00, and the valid corpus vectors omit it.

        Only meaningful for v2 -- on a v0 psbt key 0x06 is just an unknown field with
        no modifiability semantics, so it must not trigger this refusal there.
        """
        if getattr(self.psbt, "version", None) != 2:
            return

        value = self.psbt.unknown.get(b"\x06")
        if value is None:
            return

        # The field is a single byte; the low two bits are the flags. Anything set
        # there means the transaction is not final.
        if int.from_bytes(value, "little") & 0x03:
            raise InvalidPSBTError(
                "Modifiable (TX_MODIFIABLE): inputs or outputs can change after you sign.",
                code=RejectCode.TX_MODIFIABLE,
            )


    def _assert_v2_complete(self):
        """
        Refuse a v2 psbt that omits fields BIP-370 makes mandatory per input and
        output, before any of its values are trusted for display or signing.

        embit parses a v2 record even when required fields are missing -- it simply
        leaves the slot empty: an output's amount becomes None (which would later die
        on `0 <= None`, a crash screen rather than a decision), an output's script
        becomes blank, and an input can lose its previous txid/vout while keeping a
        witness_utxo. Each of those is refused here instead of reaching the
        accounting or signing code half-described:

          * every input must name the utxo it spends (previous txid + vout) as well
            as carry utxo data -- the latter already trips MISSING_UTXO in
            _validate_input, exactly as for v0;
          * every output must carry an amount and a script.
        """
        if getattr(self.psbt, "version", None) != 2:
            return

        for i, inp in enumerate(self.psbt.inputs):
            if inp.txid is None or inp.vout is None:
                raise InvalidPSBTError(
                    f"Input {i} has no previous output (txid/vout).",
                    code=RejectCode.MISSING_UTXO,
                )

        vout = self.psbt.tx.vout
        for i, out in enumerate(vout):
            value = out.value
            if value is None or not (0 <= value <= MAX_MONEY):
                raise InvalidPSBTError(
                    f"Output {i} has no valid amount.",
                    code=RejectCode.AMOUNT_OUT_OF_RANGE,
                )
            script = out.script_pubkey
            if script is None or len(script.data) == 0:
                # An empty script has no address to show the user, so it cannot be
                # authorised -- the same reason an unknown witness version is refused.
                raise InvalidPSBTError(
                    f"Output {i} has no script.",
                    code=RejectCode.UNDISPLAYABLE_OUTPUT,
                )


    def _check_tx_structure(self):
        """
        Refuse a transaction consensus would reject whatever it paid, and outputs with
        nothing to show.

        * No inputs: not a transaction. (No outputs is refused too, but in
          _parse_outputs, so that a more specific finding about the inputs -- a
          SIGHASH_SINGLE with no output to commit to, say -- is the one reported.)
        * The same outpoint spent twice: invalid, and its amount would be counted
          twice, into the fee on screen.
        * An output with an empty script: nothing to show the user. (Checked here for
          v0 too; _assert_v2_complete covers the v2 fields being absent.)
        """
        if not self.psbt.inputs:
            raise InvalidPSBTError("The transaction has no inputs.",
                                   code=RejectCode.INVALID_TRANSACTION)
        seen = set()
        for i, inp in enumerate(self.psbt.inputs):
            outpoint = (inp.txid, inp.vout)
            if outpoint in seen:
                raise InvalidPSBTError(
                    f"Input {i} spends the same output as an earlier input.",
                    code=RejectCode.INVALID_TRANSACTION,
                )
            seen.add(outpoint)

        for i, out in enumerate(self.psbt.tx.vout):
            if out.script_pubkey is None or len(out.script_pubkey.data) == 0:
                raise InvalidPSBTError(
                    f"Output {i} has no script.",
                    code=RejectCode.UNDISPLAYABLE_OUTPUT,
                )


    @staticmethod
    def _validate_input(index: int, inp: InputScope):
        """
        Structural checks on a single input, before any of its values are
        trusted for display.

        A signature commits to the input amount (BIP-143) and to the script being
        satisfied. If the psbt's own description of the prevout is internally
        inconsistent, nothing derived from it -- the fee, the amounts on screen --
        means anything.
        """
        witness_utxo = inp.witness_utxo
        non_witness_utxo = inp.non_witness_utxo

        if witness_utxo is None and non_witness_utxo is None:
            # Without a prevout there is no amount and no script to show; the
            # old code left `script_pubkey` unbound and died with a NameError.
            raise InvalidPSBTError(
                f"Input {index} has no utxo",
                code=RejectCode.MISSING_UTXO,
            )

        if non_witness_utxo is not None:
            # non_witness_utxo is the whole previous transaction, so unlike
            # witness_utxo it can be proven: it has to hash to the txid this input
            # spends. A legacy signature commits to no amount at all, so an altered
            # previous tx is enough to understate an input and hide the difference
            # in the fee, in a single signing. (embit's InputScope.verify does the
            # same hash, but raises bare exceptions and skips inputs without one.)
            if non_witness_utxo.txid() != inp.txid:
                raise InvalidPSBTError(
                    f"Input {index} previous tx does not match the txid it spends.",
                    code=RejectCode.UTXO_MISMATCH,
                )
            if inp.vout is None or not 0 <= inp.vout < len(non_witness_utxo.vout):
                raise InvalidPSBTError(
                    f"Input {index} spends an output its previous tx does not have.",
                    code=RejectCode.UTXO_MISMATCH,
                )
            # Proven above; let embit record it too (InputScope.is_verified).
            inp.verify()

        if witness_utxo is not None and non_witness_utxo is not None:
            # Both forms supplied: they must describe the same prevout. This is
            # the BIP-143 amount-binding attack -- a lowered witness_utxo value
            # understates the fee on screen while the signature stays valid.
            real = non_witness_utxo.vout[inp.vout]
            if (witness_utxo.value != real.value
                    or witness_utxo.script_pubkey.data != real.script_pubkey.data):
                raise InvalidPSBTError(
                    f"Input {index} utxo does not match the previous tx.",
                    code=RejectCode.UTXO_MISMATCH,
                )

        utxo = witness_utxo if witness_utxo is not None else non_witness_utxo.vout[inp.vout]

        if not 0 <= utxo.value <= MAX_MONEY:
            raise InvalidPSBTError(
                f"Input {index} amount out of range: {utxo.value}",
                code=RejectCode.AMOUNT_OUT_OF_RANGE,
            )

        script_pubkey = utxo.script_pubkey
        script_type = script_pubkey.script_type()

        # Anything other than SIGHASH_ALL hands the coordinator authority the
        # user was never shown: over the other inputs (ANYONECANPAY), over the
        # outputs (NONE), or over the SIGHASH_SINGLE bug value. embit's
        # sign_with() already declines to produce such a signature, but that
        # only surfaces as a generic error after the user has reviewed the whole
        # transaction. Refuse at load, with a reason.
        allowed_sighash = (None, SIGHASH_ALL)
        if script_type == "p2tr":
            # BIP-341: 0x00 means "default", which is SIGHASH_ALL.
            allowed_sighash += (SIGHASH_DEFAULT,)
        if inp.sighash_type not in allowed_sighash:
            raise InvalidPSBTError(
                f"Input {index} needs sighash {inp.sighash_type:#04x}, not SIGHASH_ALL.",
                code=RejectCode.UNSUPPORTED_SIGHASH,
            )

        if witness_utxo is not None and not (
            PSBTParser._is_witness_program(script_pubkey) or script_type == "p2sh"
        ):
            # witness_utxo is only meaningful for a segwit (or segwit-wrapped)
            # prevout; anything else is a fabricated prevout description.
            raise InvalidPSBTError(
                f"Input {index} utxo declares a {script_type} script.",
                code=RejectCode.INVALID_WITNESS_UTXO,
            )

        # Every input must supply exactly the scripts its scriptPubKey commits to: a
        # p2sh or p2wsh scriptPubKey holds only a hash, so the supplied script is
        # rebuilt into it and compared, and any script beyond those is refused. A
        # misleading script could otherwise distort how the parser reads the wallet
        # being spent from, and so which outputs it treats as change.
        #
        # TODO: Support finalized inputs, such as a payjoin receiver's input.
        # Finalizing an input clears its script fields and leaves the script only in
        # its final scriptSig or witness, so a finalized p2sh or p2wsh input is
        # refused here for missing its script. Recover the script from the final
        # fields, verify it the same way, and read the policy from it.
        effective_type = script_type
        if script_type == "p2sh":
            if inp.redeem_script is None:
                raise InvalidPSBTError(
                    f"Input {index} is p2sh with no redeem_script.",
                    code=RejectCode.MISSING_INPUT_SCRIPT,
                )
            if script.p2sh(inp.redeem_script).data != script_pubkey.data:
                raise InvalidPSBTError(
                    f"Input {index} redeem_script does not match.",
                    code=RejectCode.SCRIPT_HASH_MISMATCH,
                )
            effective_type = inp.redeem_script.script_type()
            if non_witness_utxo is None and effective_type not in ("p2wpkh", "p2wsh"):
                # A p2sh that wraps no witness program is legacy (e.g. bare p2sh
                # multisig): its signature commits to no amount, so a witness_utxo
                # alone is an unprovable claim about it.
                raise InvalidPSBTError(
                    f"Input {index} is legacy p2sh with no previous tx.",
                    code=RejectCode.INVALID_WITNESS_UTXO,
                )

        if effective_type == "p2wsh":
            if inp.witness_script is None:
                raise InvalidPSBTError(
                    f"Input {index} is p2wsh with no witness_script.",
                    code=RejectCode.MISSING_INPUT_SCRIPT,
                )
            expected = inp.redeem_script if script_type == "p2sh" else script_pubkey
            if script.p2wsh(inp.witness_script).data != expected.data:
                raise InvalidPSBTError(
                    f"Input {index} witness_script does not match.",
                    code=RejectCode.SCRIPT_HASH_MISMATCH,
                )
        elif inp.witness_script is not None:
            # A witness_script on anything but a p2wsh input hashes to nothing and
            # can only mislead.
            raise InvalidPSBTError(
                f"Input {index} has a stray witness_script.",
                code=RejectCode.EXTRANEOUS_WITNESS_SCRIPT,
            )

        if inp.redeem_script is not None and script_type != "p2sh":
            # Likewise a redeem_script on anything but a p2sh input (e.g. one on a
            # native segwit input) commits to nothing.
            raise InvalidPSBTError(
                f"Input {index} has a stray redeem_script.",
                code=RejectCode.EXTRANEOUS_REDEEM_SCRIPT,
            )


    def _parse_inputs(self, child_key_derivation_cache: dict):
        """
        Validates every input (see _validate_input), totals their now-verified amounts
        as verified_input_amount, and determines the wallet policy. Every input must
        resolve to the same policy, otherwise RejectCode.MIXED_INPUTS.
        """
        self.verified_input_amount = 0
        verified_input_amount = 0
        self.num_inputs = len(self.psbt.inputs)
        self.verified_input_prefixes = set()
        self.verified_max_input_index = -1
        self.verified_max_input_index_by_branch = {}
        self.verified_min_input_index_by_base = {}
        self.input_key_origins = set()
        # can_verify_derivations is established in parse(), before the ownership
        # scan that also depends on it.
        for i, inp in enumerate(self.psbt.inputs):
            PSBTParser._validate_input(i, inp)

            # Every cosigner's account, as the inputs' own scripts attest to it.
            # A cosigner's derivation can't be re-derived here, but an entry whose
            # key the spent script actually holds is the coordinator describing the
            # wallet it is spending from -- the reference a change output's
            # cosigner paths are compared against.
            multisig_script = inp.witness_script or inp.redeem_script
            if multisig_script is not None:
                for public_key, derivation_path_obj in inp.bip32_derivations.items():
                    derivation = derivation_path_obj.derivation
                    if len(derivation) >= 2 and public_key.sec() in multisig_script.data:
                        self.input_key_origins.add(
                            (derivation_path_obj.fingerprint, tuple(derivation[:-2]))
                        )

            # _validate_input proved the utxo (or refused the psbt), and that a
            # witness_utxo supplied alongside a non_witness_utxo agrees with it.
            verified_input_amount += inp.utxo.value
            script_pubkey = inp.script_pubkey

            inp_policy = PSBTParser._get_policy(inp, script_pubkey, self.psbt.xpubs, child_key_derivation_cache)
            if self.policy == None:
                self.policy = inp_policy
            else:
                if self.policy != inp_policy:
                    # TODO: Read the policy only from the user's own inputs. Requiring
                    # every input to share one policy rejects a collaborative spend whose
                    # other party spends from a different script type or multisig wallet,
                    # which is allowed by BIP-174 and BIP-78.
                    raise InvalidPSBTError(
                        "Mixed inputs in the transaction",
                        code=RejectCode.MIXED_INPUTS,
                    )

            # Every claim on this seed that re-derived (_verify_claimed_derivation_paths)
            # must also be a key the input's committed script spends with: the coordinator
            # could attach a genuine key of ours to a coin someone else owns. Only the
            # claims that pass both are kept, and only they are evidence of where this
            # wallet keeps its keys -- what the change-binding checks measure against.
            # Skipped when there is no key to verify against: a seedless multisig
            # pre-parse, or WIF / BIP38 signing. Nothing there can become evidence, and
            # the absence of evidence must not read as evidence of absence --
            # is_reachable_derivation gets None rather than an empty set in that case.
            if self.can_verify_derivations:
                committed = self._script_committed_input_paths(inp, inp_policy, i, child_key_derivation_cache)
                self.verified_input_derivation_paths[i] = committed
                for derivation_path_obj in committed:
                    derivation = derivation_path_obj.derivation
                    if len(derivation) >= 2:
                        self.verified_input_prefixes.add(tuple(derivation[:-2]))
                    self.verified_max_input_index = max(
                        self.verified_max_input_index,
                        derivation[-1] & 0x7FFFFFFF,
                    )
                    if len(derivation) >= 2 and derivation[-1] < bip32.HARDENED_INDEX:
                        key = (tuple(derivation[:-2]), derivation[-2] & 0x7FFFFFFF)
                        self.verified_max_input_index_by_branch[key] = max(
                            self.verified_max_input_index_by_branch.get(key, -1),
                            derivation[-1],
                        )
                        base_path = tuple(derivation[:-2])
                        self.verified_min_input_index_by_base[base_path] = min(
                            self.verified_min_input_index_by_base.get(base_path, derivation[-1]),
                            derivation[-1],
                        )

        # Each input was range-checked on its own; together they can still claim
        # more than can exist.
        if verified_input_amount > MAX_MONEY:
            raise InvalidPSBTError(
                f"Inputs total {verified_input_amount} sats, more than can exist.",
                code=RejectCode.AMOUNT_OUT_OF_RANGE,
            )

        # Only assigned once every input has passed, so a rejected psbt leaves no
        # partial total.
        self.verified_input_amount = verified_input_amount

    @staticmethod
    def is_reachable_derivation(derivation: list[int], input_prefixes: set | None) -> bool:
        """
        Whether a wallet scanning for this seed's addresses will ever find this
        one.

        The expectation is taken from the inputs rather than hardcoded: every
        input is a utxo the wallet already found, so the account prefix they
        share -- everything above the trailing branch/index pair -- is proof of
        where this wallet actually keeps its keys. A change output has to sit
        under that same prefix, on the receive (0) or change (1) branch.

        Deriving the rule from the inputs rather than asserting a fixed depth
        lets a genuinely unusual wallet layout work unchanged, while still
        refusing a change path that has been moved somewhere the wallet will
        never look.

        `input_prefixes` is None when no evidence could be gathered at all --
        the psbt carries no input bip32 derivations, or there was no key to
        verify them against (WIF/BIP38, or a seedless multisig pre-parse). Only
        the branch is checked then.

        An *empty set* is different and deliberately fails everything: we had a
        key to verify with and still gathered nothing, either because the inputs
        carried no derivations or because none held up. Such a psbt cannot be
        signed anyway -- without a usable input derivation there is no key to
        sign with -- and treating "no evidence" as permission would let an
        attacker switch the check off just by withholding it.
        """
        if len(derivation) < 2:
            return False
        if derivation[-2] not in (0, 1):
            return False
        if derivation[-1] >= bip32.HARDENED_INDEX:
            # A hardened address index cannot sit on a receive or change branch: an
            # xpub-based scanner can't derive it, so the coins would never be found.
            return False
        if input_prefixes is not None and tuple(derivation[:-2]) not in input_prefixes:
            return False
        return True


    def _is_reachable_cosigner_derivation(self, derivation_path_obj: DerivationPath) -> bool:
        """
        is_reachable_derivation for another cosigner's key on a change output.

        A multisig output is only the wallet's if *every* cosigner's key sits where
        the wallet derives it. Each cosigner is held to its own account, as the
        inputs show it (input_key_origins) -- not to this seed's. Cosigners need not
        share an account: a managed-multisig provider may keep its key at, say,
        m/48h/1h/778h/2h while the user's are at m/48h/1h/0h/2h (issue #477).

        A fingerprint the inputs say nothing about falls back to this seed's own
        prefixes, which is what every cosigner was held to before.
        """
        derivation = derivation_path_obj.derivation
        fingerprint = derivation_path_obj.fingerprint
        cosigner_prefixes = {
            prefix for fp, prefix in self.input_key_origins if fp == fingerprint
        }
        return PSBTParser.is_reachable_derivation(
            derivation, cosigner_prefixes or self.verified_input_prefixes
        )


    @staticmethod
    def _scope_derivations(scope: InputScope | OutputScope) -> list[list[int]]:
        """Every claimed bip32 derivation on a scope, taproot and non-taproot alike."""
        derivations = [d.derivation for d in scope.bip32_derivations.values()]
        derivations += [d.derivation for _, d in scope.taproot_bip32_derivations.values()]
        return derivations


    @staticmethod
    def _first_claimed_derivation_path(scope: InputScope | OutputScope) -> list[int] | None:
        """
        The first coordinator-claimed derivation path on a scope, or None.

        Only used when there is no BIP32 tree to verify against (the seedless
        multisig pre-parse), where the change_data has to carry some path for the
        view to display and the descriptor check is what ultimately verifies the
        output.
        """
        for derivation_path_obj in scope.bip32_derivations.values():
            return list(derivation_path_obj.derivation)
        for _leaf_hashes, derivation_path_obj in scope.taproot_bip32_derivations.values():
            return list(derivation_path_obj.derivation)
        return None


    @staticmethod
    def _scope_keyed_derivations(scope: InputScope | OutputScope) -> list[tuple]:
        """
        Every claimed derivation paired with the pubkey it claims to produce, and
        whether that claim is a taproot one. Taproot keys are stored x-only and so
        have to be compared differently -- see seed_owns_pubkey.
        """
        triples = [(pub, d.derivation, False) for pub, d in scope.bip32_derivations.items()]
        triples += [(pub, d.derivation, True) for pub, (_, d) in scope.taproot_bip32_derivations.items()]
        return triples


    def _script_committed_input_paths(self, inp: InputScope, inp_policy: dict, index: int,
                                      child_key_derivation_cache: dict) -> List[DerivationPath]:
        """
        The verified claims on this input whose key the input's committed script really
        spends with, in psbt order.

        Raises:
          * INPUT_OWNERSHIP_CONTRADICTION: a claim on this seed re-derived, but the
            committed script does not use that key. A decoy, treated as an attack.
          * UNSUPPORTED_SCRIPT_PATH: none of the claims pass, and at least one is a key
            in a taproot script tree leaf, so this seed could only sign the input
            through a script path spend.
        """
        verified = self.verified_input_derivation_paths[index]
        script_pubkey = inp.script_pubkey
        committed = []
        has_leaf_key_claim = False

        def _derived_key(derivation_path_obj):
            return PSBTParser._derive_with_cache_via_derivation_path(
                self.root, derivation_path_obj, child_key_derivation_cache, root_path=self.root_path,
            ).get_public_key()

        def _contradiction(derivation_path_obj):
            return InvalidPSBTError(
                f"Input {index} claims this seed at {bip32.path_to_str(derivation_path_obj.derivation)} "
                f"but its committed script does not use that key.",
                code=RejectCode.INPUT_OWNERSHIP_CONTRADICTION,
            )

        for public_key, derivation_path_obj in inp.bip32_derivations.items():
            if derivation_path_obj not in verified:
                continue
            if not PSBTParser._input_spends_with_key(inp, inp_policy, script_pubkey, _derived_key(derivation_path_obj)):
                raise _contradiction(derivation_path_obj)
            committed.append(derivation_path_obj)

        for public_key, (leaf_hashes, derivation_path_obj) in inp.taproot_bip32_derivations.items():
            if derivation_path_obj not in verified:
                continue
            if PSBTParser._input_spends_with_key(inp, inp_policy, script_pubkey, _derived_key(derivation_path_obj)):
                committed.append(derivation_path_obj)
            elif leaf_hashes:
                # A key in a script tree leaf: signing with it takes a script path spend,
                # not supported yet, so the entry is dropped.
                has_leaf_key_claim = True
            elif inp_policy["type"] == "p2tr" and inp.taproot_merkle_root is None:
                # Claimed as the internal key, but with no merkle root supplied the tweak
                # can't be rebuilt. An omitted optional field is not a contradiction, so
                # the entry is dropped.
                pass
            else:
                raise _contradiction(derivation_path_obj)

        if not committed and has_leaf_key_claim:
            # Held rather than raised
            self.held_input_findings.append(InvalidPSBTError(
                f"Input {index} can only be signed through a taproot script path spend.",
                code=RejectCode.UNSUPPORTED_SCRIPT_PATH,
            ))

        return committed


    @staticmethod
    def _input_spends_with_key(inp: InputScope, inp_policy: dict, script_pubkey, public_key: PublicKey) -> bool:
        """
        Whether public_key is one of the keys the input actually spends with.

        Single sig: rebuild the scriptPubKey from the key and compare.

        Taproot: a key path spend uses the internal key tweaked by the input's merkle
        root (an empty one when the psbt supplies none) -- the same tweak embit signs
        with. The fork used to compare against PSBT_IN_TAP_INTERNAL_KEY instead, which
        is itself a coordinator claim; this rebuilds the scriptPubKey the coin commits to.

        Multisig: look for the key among the pubkeys of the supplied script, which
        _validate_input has already tied to the scriptPubKey.
        """
        policy_type = inp_policy["type"]

        if policy_type == "p2tr":
            tweaked_public_key = public_key.taproot_tweak(inp.taproot_merkle_root or b"")
            OP_1 = b"\x51"  # segwit version byte
            OP_PUSHBYTES_32 = b"\x20"
            return OP_1 + OP_PUSHBYTES_32 + tweaked_public_key.xonly() == script_pubkey.data

        if policy_type in ("p2pkh", "p2sh-p2wpkh", "p2wpkh"):
            return PSBTParser._build_singlesig_script(policy_type, public_key).data == script_pubkey.data

        if policy_type in ("p2wsh", "p2sh-p2wsh"):
            committed_script = inp.witness_script
        elif policy_type == "p2sh":
            committed_script = inp.redeem_script
        else:
            # embit reports bare scripts (bare multisig, p2pk) as None. Their keys sit
            # in the scriptPubKey itself.
            return public_key.sec() in script_pubkey.data

        if committed_script is None:
            return False
        try:
            return PSBTParser._multisig_script_contains_key(committed_script, public_key)
        except (ValueError, EmbitError):
            # Not a multisig script (e.g. a p2wsh timelock around one key). The key, if
            # the script uses it, is pushed verbatim.
            return public_key.sec() in committed_script.data


    def _change_index_base(self, change_derivation_path: List[int]) -> int:
        """
        The address index a change output is measured from: the highest verified,
        non-hardened input index of this seed at the same base path (account) and
        branch, or 0 when no such input exists.

        Per account because each base path is its own wallet. Per branch because a
        wallet's branches advance independently: one that mostly receives has its
        receive branch far ahead of its change branch (a real wallet: receive at 152,
        change at 6), so a receive input's index says nothing about how far the change
        branch has been scanned. With no input on the branch there is no evidence of
        how far it has advanced, so the count starts from 0. Hardened input indices are
        left out: no xpub-based scanner derives them.
        """
        key = (tuple(change_derivation_path[:-2]), change_derivation_path[-2] & 0x7FFFFFFF)
        return max(self.verified_max_input_index_by_branch.get(key, 0), 0)


    def _is_change_address_index_within_window(self, change_derivation_path: List[int]) -> bool:
        """
        Whether a wallet is likely to find change at this address index. Flagged, not
        refused. The index has to be within both:
          * CHANGE_ADDRESS_GAP_LIMIT (BIP-44's 20) of _change_index_base: where a wallet
            scanning with the standard gap limit will still find it.
          * CHANGE_ADDRESS_INDEX_WINDOW of the lowest input index in the account, which an
            added input can't raise.
        """
        if len(change_derivation_path) < 2:
            return False
        address_index = change_derivation_path[-1] & 0x7FFFFFFF
        lowest = self.verified_min_input_index_by_base.get(tuple(change_derivation_path[:-2]), 0)
        return (
            address_index <= self._change_index_base(change_derivation_path) + PSBTParser.CHANGE_ADDRESS_GAP_LIMIT
            and address_index <= lowest + PSBTParser.CHANGE_ADDRESS_INDEX_WINDOW
        )


    @staticmethod
    def _hardened_account(base_path) -> tuple:
        """
        base_path up to its last hardened level: the deepest point an xpub for it can have
        been exported from without private keys. Everything past it can be derived by
        anyone holding that xpub.
        """
        base_path = tuple(base_path)
        while base_path and base_path[-1] < bip32.HARDENED_INDEX:
            base_path = base_path[:-1]
        return base_path


    def _flag_unusual_change_paths(self):
        """
        RiskWarning.UNUSUAL_CHANGE_PATH: single sig change at an unhardened base path below
        an account whose other inputs sit somewhere else.

        The change rules accept any base path our inputs show. For segwit v0 a fabricated
        input is ruled out by _evaluate_input_base_paths, but a genuine one is not: anyone
        with the account xpub (m/84h/0h/0h, say) can send dust to our key at
        m/84h/0h/0h/7/0/3 and spend it along with the wallet's own coins, and change at
        m/84h/0h/0h/7/1/5 then passes. The coins stay ours, but no wallet looks there.

        Only a mix is flagged. When every input of ours is at one base path, that is how
        this wallet is set up, however unusual the path. Two hardened accounts are not
        flagged either: an account xpub can't derive its way into another account.

        A warning rather than a refusal, since an honest wallet could be built this way.

        Multisig is left out: its change is checked against the cosigners' xpubs or the
        wallet's descriptor, and BIP-45 wallets have an unhardened level in the base path.
        """
        self.unusual_change_paths = []
        if (not self.can_verify_derivations or not isinstance(self.policy, dict)
                or self.policy.get("type") not in PSBTParser.SINGLE_SIG_POLICY_TYPES):
            return

        input_base_paths = {
            tuple(d.derivation[:-2]) for paths in self.verified_input_derivation_paths for d in paths
        }
        for change_data in self.change_data:
            change_path = list(change_data["verified_derivation_path"])
            base_path = tuple(change_path[:-2])
            account = PSBTParser._hardened_account(base_path)
            if base_path == account:
                # The standard place for it: directly below the hardened account
                continue
            others = [
                other for other in input_base_paths
                if other != base_path and PSBTParser._hardened_account(other) == account
            ]
            if others:
                change_data["is_unusual_path"] = True
                # The shortest is the likeliest to be the wallet's real one
                self.unusual_change_paths.append((change_path, list(min(others, key=lambda path: (len(path), path)))))

        if self.unusual_change_paths:
            self.risk_warnings.add(RiskWarning.UNUSUAL_CHANGE_PATH)


    def _flag_network_mismatch(self):
        """
        RiskWarning.NETWORK_MISMATCH: an input key's path has the coin type of a network
        other than the one in Settings (0h for mainnet, 1h for testnet and regtest).

        The coin type is the only trace of a network in a psbt. Our own paths are checked
        after they have been re-derived, and embit needs the true path to sign, so a
        coordinator can't disguise them. Without a seed to re-derive with (a smartcard
        multisig), the inputs' claimed paths are read instead.

        Paths that don't have a coin type say nothing and are not flagged. A warning rather
        than a refusal, because some wallets use 0h on every network.
        """
        expected = 0 if self.network == SettingsConstants.MAINNET else 1
        if self.can_verify_derivations:
            paths = [d.derivation for verified in self.verified_input_derivation_paths for d in verified]
        else:
            paths = [path for inp in self.psbt.inputs for path in PSBTParser._scope_derivations(inp)]

        for path in paths:
            if len(path) < 2 or path[0] - bip32.HARDENED_INDEX not in PSBTParser.COIN_TYPE_PURPOSES:
                continue
            coin_type = path[1] - bip32.HARDENED_INDEX
            if coin_type in (0, 1) and coin_type != expected:
                self.risk_warnings.add(RiskWarning.NETWORK_MISMATCH)
                return


    def _evaluate_input_base_paths(self):
        """
        Single sig segwit v0 only: refuses this seed's inputs at more than one base path
        when any of them lacks a non_witness_utxo.

        A segwit v0 signature commits only to its own input, so a coordinator can add a
        coin of its own and describe it with a witness_utxo that pays one of our keys.
        The change rules trust our inputs' base paths, so such a fabricated input could
        license change at a base path of the attacker's choosing among the xpubs it
        holds. At least one of our inputs must be genuine (the coordinator needs our
        signatures on it), but with differing base paths there is no telling which. A
        non_witness_utxo can't be faked without breaking the transaction, and taproot
        commits to every input, so those are exempt; multisig has its cosigner checks.
        Upstream's PSBTUnverifiableMixedInputBasePathsError.

        Note that Bitcoin Core's joinpsbts / Electrum's "Join inputs/outputs" can build
        such a psbt honestly; it is refused anyway.
        """
        if not self.can_verify_derivations or not isinstance(self.policy, dict):
            return
        if self.policy.get("type") not in ("p2wpkh", "p2sh-p2wpkh"):
            return

        base_paths = set()
        has_witness_only_input = False
        for i, paths in enumerate(self.verified_input_derivation_paths):
            if not paths:
                # Another party's input, in a collaborative spend for example
                continue
            base_paths.add(tuple(paths[0].derivation[:-2]))
            if self.psbt.inputs[i].non_witness_utxo is None:
                has_witness_only_input = True

        if len(base_paths) > 1 and has_witness_only_input:
            raise InvalidPSBTError(
                f"Inputs are at {len(base_paths)} base paths and at least one has no non_witness_utxo.",
                code=RejectCode.UNVERIFIABLE_MIXED_INPUT_PATHS,
            )


    def _parse_outputs(self, child_key_derivation_cache: dict):
        """
        Sorts each output into change coming back to this seed, an external spend, or
        OP_RETURN data, and totals the amounts for each. Note that self-transfer/receive
        outputs are also considered "change".

        Most of the work here is sorting through the psbt's claims about which, if any,
        outputs are paying a key that can be derived from our seed, and then doing all
        possible independent verifications for the given output data.

        The refusals this raises carry RejectCode (see InvalidPSBTError) rather than a
        dedicated exception type per condition; the view layer routes on the code.
        """

        """********************* How output ownership is determined *********************
        Many outputs are obviously NOT ours. An output is only considered possible
        change if its policy matches the inputs' policy "shape" (script type, plus m-of-n
        for multisig; see parse()); anything else is recorded as an external spend.

        The psbt will usually annotate which key(s) a change output pays (see embit's
        bip32_derivations and taproot_bip32_derivations), but this is just a claim
        supplied by the coordinator. These annotations are not authoritative. But such
        claims are significant; if our checks prove that the claim is false, we consider
        the deception an attack.

        -- Proving the claim --
        The output's scriptPubKey determines where the value ACTUALLY goes. But the
        scriptPubKey only contains a hash of the spending conditions (note: taproot uses a
        tweaked key instead), so we can't simply inspect the scriptPubKey to determine if
        the output is ours.

        We must build our own version of the scriptPubKey via:
          * single sig: derive a key from our seed using the claimed derivation path.
          * multisig: hash the claimed witness_script or redeem_script, then check that a
            key derived from our seed is among that script's keys.

        That leaves us holding two independent answers about the same output: which key it
        commits to (our rebuild, matched against the scriptPubKey), and which key the psbt
        says it commits to (the claim). We evaluate the output on those two facts:

                                     | claims this seed     | doesn't claim this seed
            -------------------------+----------------------+-------------------------
            commits to our key       | presumed change      | contradiction
            commits to another key   | contradiction        | presumed external spend

        If our two answers contradict each other, the psbt has been caught in a deception.
        We raise an exception and reject the psbt.

        Multisig change can't be fully verified until later in the process, so we use
        "presumed" to avoid conveying a false impression of certainty. Single sig carries
        its own note later in this function about its guarantees.

        (note one exception: a taproot mismatch is only rejected when the psbt supplies the
        output's script tree. A script tree tweaks our internal key, so an honest taproot
        change output fails to match too, and without the tree we cannot tell that apart
        from an output that claims our key but pays someone else. Those mismatches pass as
        EXTERNAL spends, are never considered "change", and are flagged for review. With
        the tree, see _match_taproot_tree_change.)
        ******************************************************************************"""
        self.spend_amount = 0
        self.change_amount = 0
        self.change_data = []
        self.fee_amount = 0
        self.op_return_amount = 0
        self.op_return_data = []
        self.op_return_amounts = []
        self.risk_warnings = set()
        self.unverified_taproot_outputs = []
        self.destination_addresses = []
        self.destination_amounts = []

        # Asking the PSBT for its transaction rebuilds that entire transaction from
        # scratch on every single request. The outputs are consulted a dozen times
        # over the course of the loop below, so grab them once now.
        vout = self.psbt.tx.vout

        if not vout:
            # With no outputs every input would be shown as fee.
            raise InvalidPSBTError("The transaction has no outputs.",
                                   code=RejectCode.INVALID_TRANSACTION)

        for i, out in enumerate(self.psbt.outputs):
            value = vout[i].value
            if not 0 <= value <= MAX_MONEY:
                raise InvalidPSBTError(
                    f"Output {i} amount out of range: {value}",
                    code=RejectCode.AMOUNT_OUT_OF_RANGE,
                )
            out_policy = PSBTParser._get_policy(out, vout[i].script_pubkey, self.psbt.xpubs, child_key_derivation_cache)
            is_presumed_change = False
            taproot_merkle_root = None

            # Is this output change? If this output's policy is superficially similar to
            # the spending wallet's policy (e.g. they're both 2-of-3 p2wsh), then it's a
            # candidate for being change.
            if i not in self.held_output_indices and self._is_change_candidate(out, out_policy):
                # Begin the extensive work to fully verify whether this output is indeed
                # change.

                # Each of these is a claim we build our proof from, then keep for the
                # follow-up check its signature type needs:
                #   * Single sig: the derivation path the seed derives a key at.
                #   * Multisig: the witness or redeem script the coordinator supplied.
                #     Only one of these will be needed, depending on the output type.
                singlesig_derivation_path = None
                multisig_script = None

                # Compared against the output's real scriptPubKey below
                rebuilt_script_pubkey = script.Script(b"")

                # multisig, we know witness script
                if self.policy["type"] == "p2wsh":
                    multisig_script = out.witness_script
                    rebuilt_script_pubkey = script.p2wsh(multisig_script)

                elif self.policy["type"] == "p2sh-p2wsh":
                    multisig_script = out.witness_script
                    rebuilt_script_pubkey = script.p2sh(script.p2wsh(multisig_script))

                # Arbitrary p2sh; includes pre-segwit multisig (m/45')
                elif self.policy["type"] == "p2sh":
                    multisig_script = out.redeem_script
                    rebuilt_script_pubkey = script.p2sh(multisig_script)

                # single-sig; taproot handled separately below.
                elif self.policy["type"] in ("p2pkh", "p2sh-p2wpkh", "p2wpkh"):
                    # Sanity check; a single sig output shouldn't have multiple derivation
                    # paths.
                    if len(out.bip32_derivations) > 1:
                        self._hold_finding(i, False, InvalidPSBTError(
                            f"Output {i} names more than one key for a single-key script.",
                            code=RejectCode.SURPLUS_DERIVATIONS,
                        ))

                    # Rebuild the scriptPubKey from the key at the claimed derivation path
                    elif len(out.bip32_derivations.values()) == 1 and self.can_verify_derivations:
                        singlesig_derivation_path = list(out.bip32_derivations.values())[0]
                        seed_public_key = PSBTParser._derive_with_cache_via_derivation_path(self.root, singlesig_derivation_path, child_key_derivation_cache, root_path=self.root_path).get_public_key()
                        rebuilt_script_pubkey = PSBTParser._build_singlesig_script(self.policy["type"], seed_public_key)
                    else:
                        # There's nothing for us to verify against so this output will be
                        # considered an external spend.
                        pass

                elif self.policy["type"] == "p2tr":
                    taproot_entries = list(out.taproot_bip32_derivations.values())

                    if len(taproot_entries) == 0:
                        # There's nothing for us to verify against so this output will be
                        # considered an external spend.
                        pass
                    else:
                        # A taproot output has exactly one internal key. So an output
                        # should not claim multiple derivation path entries for the
                        # internal key. However, taproot outputs can have additional
                        # entries for keys in script tree leaves. So we count just the
                        # internal key claims:
                        internal_key_claims = sum(1 for leaf_hashes, _ in taproot_entries if not leaf_hashes)
                        if internal_key_claims > 1:
                            self._hold_finding(i, False, InvalidPSBTError(
                                f"Output {i} names more than one taproot internal key.",
                                code=RejectCode.SURPLUS_DERIVATIONS,
                            ))

                        elif self.can_verify_derivations and taproot_tree.PSBT_OUT_TAP_TREE in out.unknown:
                            # The psbt supplies the output's script tree, so whether our
                            # key is its internal key can be settled, and whether the tree
                            # is our wallet's can be compared with the inputs.
                            tree_change_path = self._match_taproot_tree_change(i, out, vout[i].script_pubkey, child_key_derivation_cache)
                            if tree_change_path is not None:
                                singlesig_derivation_path = tree_change_path
                                taproot_merkle_root = taproot_tree.parse_tap_tree(out.unknown[taproot_tree.PSBT_OUT_TAP_TREE]).hash
                                rebuilt_script_pubkey = vout[i].script_pubkey
                                # The output's entries for keys in its leaves were compared
                                # with the inputs' as part of the tree. The path rules
                                # below are about where the output itself sits.
                                self.verified_output_derivation_paths[i] = [tree_change_path]

                        elif len(taproot_entries) == 1 and internal_key_claims == 1 and self.can_verify_derivations:
                            leaf_hashes, singlesig_derivation_path = taproot_entries[0]
                            seed_public_key = PSBTParser._derive_with_cache_via_derivation_path(self.root, singlesig_derivation_path, child_key_derivation_cache, root_path=self.root_path).get_public_key()
                            rebuilt_script_pubkey = PSBTParser._build_singlesig_script(self.policy["type"], seed_public_key)
                        else:
                            # This output has at least one derivation path entry for a key
                            # in a script tree leaf, but the psbt did not supply the tree,
                            # so we can't reconstruct the output's correct scriptPubKey. So
                            # this output will fail to match its scriptPubKey below, at
                            # which point it will be considered an external spend. This is
                            # the best we can do when we cannot verify ownership.
                            pass

                else:
                    # Safety catch-all: any new script types will need explicit handling
                    # above. Note that embit reports unrecognized script types as `None`,
                    # which is also caught here.
                    raise InvalidPSBTError(
                        f"Unsupported script type: {self.policy['type']}",
                        code=RejectCode.UNDISPLAYABLE_OUTPUT,
                    )

                verified_derivation_paths = (
                    self.verified_output_derivation_paths[i]
                    if self.can_verify_derivations else []
                )

                if i in self.held_output_indices:
                    # A surplus check above held a finding, so which of this output's
                    # entries describes it can't be told. It is counted as a spend.
                    pass

                elif rebuilt_script_pubkey.data == vout[i].script_pubkey.data:
                    # The scriptPubKey we created using our own seed matched what this
                    # output is actually committing to.

                    if singlesig_derivation_path is not None:
                        if verified_derivation_paths == []:
                            # The output pays this seed but the psbt claimed a different
                            # fingerprint here. We treat this deception as an attack.
                            raise InvalidPSBTError(
                                f"Output {i} pays this seed at "
                                f"{bip32.path_to_str(singlesig_derivation_path.derivation)} but "
                                f"does not claim it there.",
                                code=RejectCode.MISLABELED_OUTPUT_OWNERSHIP,
                            )

                        if verified_derivation_paths != [singlesig_derivation_path]:
                            # Shouldn't be able to reach here: the surplus check above
                            # allows only one entry, and the ownership scan refuses a
                            # scope populating both derivation path maps, so the scan can
                            # only have verified this same path.
                            raise RuntimeError(f"Output {i} verified at a path it does not pay")

                        # We've now verified that the key we derived from our seed at the
                        # claimed path is the key this output pays. Despite the "presumed"
                        # variable name, the output IS provably ours.
                        is_presumed_change = True

                    elif multisig_script is not None:
                        if not self.can_verify_derivations:
                            # Seedless pre-parse (the smartcard multisig flow) or
                            # WIF/BIP38 signing: there is no BIP32 tree to prove this
                            # seed's participation with. That the rebuilt script
                            # matched proves nothing -- the coordinator supplied the
                            # script, so it matches for an attacker's own m-of-n just
                            # as well. Only a known-good descriptor can identify the
                            # output as change; until then it is a payment, and
                            # PSBTIdentifyChangeView offers to load one.
                            if (self._trusted_descriptor is not None
                                    and self._descriptor_owns_output(self._trusted_descriptor, i)):
                                is_presumed_change = True
                            else:
                                self.unidentified_change_outputs.append(i)

                        elif verified_derivation_paths == []:
                            # No entry claimed this seed's fingerprint, but we already
                            # have everything we need to see if our seed is actually in
                            # the output script.
                            for derivation_path_obj in out.bip32_derivations.values():
                                # Each entry pairs a derivation path with the public key
                                # the coordinator says sits there. Both are its own
                                # claims, so we read only the path and derive the key
                                # ourselves.
                                seed_public_key = PSBTParser._derive_with_cache_via_derivation_path(self.root, derivation_path_obj, child_key_derivation_cache, root_path=self.root_path).get_public_key()

                                if PSBTParser._multisig_script_contains_key(multisig_script, seed_public_key):
                                    # The output pays a multisig this seed is part
                                    # of, but the psbt did not claim our key there.
                                    # We treat this deception as an attack.
                                    raise InvalidPSBTError(
                                        f"Output {i} commits to this seed's key at "
                                        f"{bip32.path_to_str(derivation_path_obj.derivation)} "
                                        f"but claims another fingerprint and/or key there.",
                                        code=RejectCode.MISLABELED_OUTPUT_OWNERSHIP,
                                    )

                            # We have derived a key from our seed for every derivation
                            # path this output supplies, but none of our keys match any
                            # of the keys in this output's script. So we consider this
                            # output an external spend.
                            pass

                        else:
                            # This output claimed that our seed is part of the receiving
                            # multisig, at one or more specific paths. So now we verify
                            # that the key at every claimed path is in the committed
                            # script.
                            for verified_derivation_path in verified_derivation_paths:
                                seed_public_key = PSBTParser._derive_with_cache_via_derivation_path(self.root, verified_derivation_path, child_key_derivation_cache, root_path=self.root_path).get_public_key()
                                if not PSBTParser._multisig_script_contains_key(multisig_script, seed_public_key):
                                    # The psbt said this output was coming back to our
                                    # seed at that path, but the key there is not in the
                                    # committed script. We treat this deception as an
                                    # attack.
                                    raise InvalidPSBTError(
                                        f"Output {i} claims this seed at "
                                        f"{bip32.path_to_str(verified_derivation_path.derivation)} but "
                                        f"its committed script does not hold that key.",
                                        code=RejectCode.FORGED_OUTPUT_OWNERSHIP,
                                    )

                            # The output should not describe more keys than are actually
                            # used in its script. We check for the more serious deceptions
                            # before this so they can be surfaced first.
                            if len(out.bip32_derivations) > self.policy["n"]:
                                # We don't try to decide if this is an attack or a
                                # mistake. Held, and the output counts as a spend.
                                self._hold_finding(i, False, InvalidPSBTError(
                                    f"Output {i} claims more keys than its script uses.",
                                    code=RejectCode.SURPLUS_DERIVATIONS,
                                ))
                                verified_derivation_paths = []

                            elif not PSBTParser._multisig_script_has_sorted_keys(multisig_script):
                                # Only sortedmulti() wallets are supported, and they sort
                                # the keys (BIP-67) in every script they derive. The order
                                # changes the address, so the user's coordinator might
                                # never find coins sent here. An honest multi() wallet
                                # produces this too, so it is not graded as an attack:
                                # held, and the output counts as a spend -- one that
                                # still pays our key, so the path rules below apply.
                                self.held_output_findings.append(InvalidPSBTError(
                                    f"Output {i} lists its multisig keys out of sorted order.",
                                    code=RejectCode.UNSORTED_MULTISIG_KEYS,
                                ))
                                self.held_output_indices.append(i)

                            # We now know that our key is in the committed script; this
                            # output does pay to a multisig that our seed is part of. But
                            # note that we do not know yet if this is truly change coming
                            # back to our wallet or if it is paying out to a different
                            # multisig that happens to include our seed. Final change
                            # verification can only happen if and when the user loads
                            # their "known-good" multisig descriptor.
                            is_presumed_change = bool(verified_derivation_paths) and i not in self.held_output_indices

                            # One thing we can rule out now: if the psbt supplied global
                            # xpubs (see _get_valid_cosigners), we can compare this output's
                            # cosigners to the inputs' cosigners. Real change should have
                            # the same cosigners; if this output's cosigners differ or
                            # fail to resolve at all, we classify this output as NOT
                            # change.
                            input_cosigners = self.policy.get("cosigners")
                            output_cosigners = out_policy.get("cosigners")
                            if input_cosigners is not None and input_cosigners != output_cosigners:
                                is_presumed_change = False

                            if is_presumed_change and "cosigners" not in self.policy:
                                # The script is a well-formed m-of-n that contains our
                                # key, but with no global xpubs nothing ties its other
                                # keys to the inputs' wallet. A different wallet that
                                # shares our key -- the same m-of-n with one cosigner
                                # swapped for an attacker's -- looks identical. Labelling
                                # it change would hide it from review, so it stays a
                                # payment unless a known-good descriptor identifies it;
                                # PSBTIdentifyChangeView offers to load one.
                                if self._trusted_descriptor is None or not self._descriptor_owns_output(self._trusted_descriptor, i):
                                    is_presumed_change = False
                                    self.unidentified_change_outputs.append(i)

                            if not is_presumed_change and not self.held_input_findings:
                                # Counted as a payment, but it still pays a key of ours, so
                                # it is held to the same path rules as change: a key of
                                # ours at a path no wallet scans is how funds get lost
                                # while the screens show an ordinary payment.
                                for d in verified_derivation_paths:
                                    if not PSBTParser.is_reachable_derivation(d.derivation, self.verified_input_prefixes):
                                        raise InvalidPSBTError(
                                            f"Output {i} pays this seed at {bip32.path_to_str(d.derivation)}, "
                                            f"outside this wallet.",
                                            code=RejectCode.UNREACHABLE_CHANGE_PATH,
                                            derivation_path=list(d.derivation),
                                        )

                elif verified_derivation_paths != [] and self.policy["type"] != "p2tr":
                    # The psbt claims one of this seed's keys on this output, yet the
                    # output does NOT pay what that claim describes. We treat this
                    # deception as an attack.
                    #   * single sig: verified that this output is not paying our seed at
                    #     the claimed derivation path.
                    #   * multisig: verified that the output's claimed script is not the
                    #     one the output commits to. Note that we haven't verified our
                    #     seed's participation in the claimed script; it's irrelevant if
                    #     that script isn't committed to in the scriptPubKey.
                    # Taproot is exempt: an output paying our internal key tweaked by
                    # a script tree fails the rebuild above even when the psbt claimed
                    # the seed truthfully, and from here that is indistinguishable
                    # from an output that claims our key and pays someone else.
                    # When the psbt supplies the tree (PSBT_OUT_TAP_TREE) the two can be
                    # told apart, and _match_taproot_tree_change has already done so. An
                    # output supplying no tree stays exempt, since an omitted optional
                    # field is not a contradiction. Either way it is shown as a payment,
                    # flagged with RiskWarning.UNVERIFIED_TAPROOT_OUTPUT.
                    raise InvalidPSBTError(
                        f"Output {i} claims this seed at "
                        f"{bip32.path_to_str(verified_derivation_paths[0].derivation)} but its "
                        f"committed script contradicts that.",
                        code=RejectCode.FORGED_OUTPUT_OWNERSHIP,
                    )

                if (self.policy["type"] == "p2tr" and not is_presumed_change
                        and verified_derivation_paths != [] and i not in self.held_output_indices):
                    self.unverified_taproot_outputs.append(i)

            if is_presumed_change and not self.held_input_findings:
                # (Skipped while an input finding is held: its claims were set aside, so
                # our inputs' evidence is incomplete and the held finding is reported
                # instead.)
                #
                # The seed can derive this scriptPubKey, but the path is not one
                # any wallet will scan for. There is no honest reason to build
                # this: splicing an extra level in, or moving off branch 0/1,
                # exists solely so a naive `path[-2] == 1` check labels the
                # output "your change" while the funds land somewhere the wallet
                # can never find them. Refuse rather than relabel -- a psbt that
                # tried to deceive the display should not be signed at all.
                #
                # This seed's keys are held to where this seed's inputs sit, and
                # each cosigner's key to where that cosigner's inputs sit. Cosigners
                # needn't share an account, so measuring theirs against ours would
                # refuse an honest wallet whose provider keeps its key elsewhere.
                if self.can_verify_derivations:
                    own_paths = self.verified_output_derivation_paths[i]
                    own = {(d.fingerprint, tuple(d.derivation)) for d in own_paths}
                    unreachable = [
                        list(d.derivation) for d in own_paths
                        if not PSBTParser.is_reachable_derivation(d.derivation, self.verified_input_prefixes)
                    ]
                    unreachable += [
                        list(d.derivation) for d in out.bip32_derivations.values()
                        if (d.fingerprint, tuple(d.derivation)) not in own
                        and not self._is_reachable_cosigner_derivation(d)
                    ]
                else:
                    # Nothing here can be told apart as this seed's, and no input
                    # was verified to measure against: only the branch is checked.
                    unreachable = [
                        d for d in self._scope_derivations(out)
                        if not PSBTParser.is_reachable_derivation(d, None)
                    ]
                if unreachable:
                    raise InvalidPSBTError(
                        f"Change path {bip32.path_to_str(unreachable[0])} is "
                        f"outside this wallet.",
                        code=RejectCode.UNREACHABLE_CHANGE_PATH,
                        derivation_path=unreachable[0],
                    )

                # Change is normally issued at the next unused index, so an index
                # far beyond what the inputs demonstrate is one the wallet's own
                # scanner may never walk to. Unlike the other refusals this is a
                # threshold rather than an impossibility, which is why it is
                # adjustable -- the view tells the user where.
                #
                # Measured per branch. Wallets that mostly receive have a receive
                # branch far ahead of their change branch (a real one: receive at 152,
                # change at 6), so measuring change against a receive input's index
                # let change land ~100 past anything the wallet scans, with no forged
                # input needed. With no input on the change output's own branch there
                # is no evidence of how far that branch has advanced, so the allowance
                # counts from index 0.
                # Measured from this seed's own verified paths: a cosigner's key sits at
                # the same branch and index in any script cosigner resolution accepts.
                if self.change_index_lookahead > 0 and self.verified_max_input_index >= 0:
                    for d in self.verified_output_derivation_paths[i]:
                        derivation = d.derivation
                        if len(derivation) < 2:
                            continue
                        index = derivation[-1] & 0x7FFFFFFF
                        base = self._change_index_base(derivation)
                        if index > base + self.change_index_lookahead:
                            raise InvalidPSBTError(
                                f"Change index {index} past gap limit "
                                f"(measured from {base} on its branch).",
                                code=RejectCode.CHANGE_INDEX_TOO_FAR,
                            )

            if vout[i].script_pubkey.data[0] == OPCODES.OP_RETURN:
                # Raises RejectCode.MALFORMED_OP_RETURN unless the script is push-only
                self.op_return_data.append(
                    PSBTParser._parse_op_return_payload(vout[i].script_pubkey.data)
                )
                self.op_return_amounts.append(vout[i].value)

                # Bitcoin Core v30 relaxed OP_RETURN standardness, so the amount
                # cannot be assumed to be zero. An OP_RETURN is provably
                # unspendable, so value attached to it is destroyed -- and, short
                # of a deliberate proof-of-burn, the only reason to attach any is
                # that a signer might not count it. Refused unless the user has
                # opted in, and then counted as spent and called out for review.
                self.op_return_amount += vout[i].value
                if vout[i].value > 0 and not self.allow_op_return_burn:
                    raise InvalidPSBTError(
                        f"Output {i} burns {vout[i].value} sats in an OP_RETURN.",
                        code=RejectCode.NONZERO_OP_RETURN,
                    )

            elif is_presumed_change:
                # Remember that "change" in this function is ANY output coming back to our
                # seed, receive addresses included. It is up to the View layer to use the
                # derivation path to determine if it should be displayed as change or
                # receive.
                addr = vout[i].script_pubkey.address(NETWORKS[SettingsConstants.map_network_to_embit(self.network)])
                # With no BIP32 tree to verify against (the seedless multisig
                # pre-parse), fall back to the coordinator's claimed path so the
                # view has something to display; the descriptor check verifies it.
                verified_path = (
                    self.verified_output_derivation_paths[i][0].derivation
                    if self.can_verify_derivations
                    else PSBTParser._first_claimed_derivation_path(out)
                )
                self.change_data.append({
                    "output_index": i,
                    "address": addr,
                    "amount": vout[i].value,
                    "verified_derivation_path": verified_path,
                    "address_index_beyond_window": bool(
                        self.can_verify_derivations
                        and not self._is_change_address_index_within_window(verified_path)
                    ),
                })
                if taproot_merkle_root is not None:
                    # The script tree the output commits to besides our key
                    self.change_data[-1]["taproot_merkle_root"] = taproot_merkle_root
                self.change_amount += vout[i].value

            else:
                try:
                    addr = vout[i].script_pubkey.address(NETWORKS[SettingsConstants.map_network_to_embit(self.network)])
                except (ValueError, EmbitError) as e:
                    # No address representation. The signing model here is that the
                    # user authorises what the screen shows, so a destination that
                    # cannot be displayed cannot be authorised -- and this used to
                    # escape as a bare ValueError, i.e. a crash screen rather than a
                    # decision.
                    #
                    # The case that matters is an output to witness version 2-16.
                    # Those versions are reserved for future soft forks and are
                    # currently anyone-can-spend, so value sent there is not merely
                    # unaddressable, it is takeable by anyone who notices. Bare
                    # multisig and other non-standard scripts land here too and are
                    # equally unreviewable.
                    raise InvalidPSBTError(
                        f"Output {i} script cannot be shown as an address.",
                        code=RejectCode.UNDISPLAYABLE_OUTPUT,
                    ) from e
                self.destination_addresses.append(addr)
                self.destination_amounts.append(vout[i].value)
                self.spend_amount += vout[i].value

        # embit computes the fee as inputs minus outputs and does not look at the sign of
        # the result. Zero is left alone: it is a pointless transaction, but not a
        # malformed one.
        self.fee_amount = self.psbt.fee()

        if self.fee_amount < 0:
            # sum(outputs) > sum(inputs). Either the psbt understates an input
            # amount or overstates an output; either way the fee on screen would
            # be a fiction.
            raise InvalidPSBTError(
                f"Outputs exceed inputs by {-self.fee_amount} sats",
                code=RejectCode.NEGATIVE_FEE,
            )

        accounted = self.spend_amount + self.change_amount + self.op_return_amount + self.fee_amount
        if accounted != self.verified_input_amount:
            raise InvalidPSBTError(
                f"Amounts do not add up: {accounted} vs {self.verified_input_amount} in.",
                code=RejectCode.AMOUNT_OUT_OF_RANGE,
            )

        self._collect_risk_warnings()
        return True


    def _match_taproot_tree_change(self, i: int, out: OutputScope, script_pubkey, child_key_derivation_cache: dict) -> DerivationPath | None:
        """
        For a taproot output whose psbt supplies its script tree: the derivation path of
        our internal key if the output is this wallet's change, otherwise None.

        Rebuilding the scriptPubKey from our key and the supplied tree is not enough. It
        proves our key can spend the output, not that nobody else can: an attacker can put
        our internal key over a leaf that pays them. So the tree must also be the tree
        this wallet uses, which the coins being spent show. Each tree is reduced to a
        template in which every key is replaced by where it comes from (our seed at a base
        path, or one of the psbt's global xpubs) relative to the address's own branch and
        index; anything else is compared as is. The output's has to equal the template of
        EVERY input of ours. One matching input would not do: a real coin the attacker
        sent to our key over their own leaf would supply it.

        Taproot signatures commit to the scriptPubKey of every input, so an input's tree
        can't be misdescribed without invalidating the transaction.

        Raises InvalidPSBTError(FORGED_OUTPUT_OWNERSHIP) if the output claims our key as
        its internal key and the supplied tree shows that it isn't.
        """
        internal_entries = [
            derivation_path_obj
            for public_key, (leaf_hashes, derivation_path_obj) in out.taproot_bip32_derivations.items()
            if derivation_path_obj in self.verified_output_derivation_paths[i] and (
                public_key.xonly() == out.taproot_internal_key.xonly() if out.taproot_internal_key is not None
                else not leaf_hashes
            )
        ]
        if len(internal_entries) != 1 or len(internal_entries[0].derivation) < 2:
            # No claim on our seed as the internal key, or one no wallet would make
            return None
        change_path = internal_entries[0]

        try:
            tree = taproot_tree.parse_tap_tree(out.unknown[taproot_tree.PSBT_OUT_TAP_TREE])
        except taproot_tree.TapTreeError as e:
            logger.debug("Output %d's script tree can't be read: %s", i, e)
            return None

        seed_public_key = PSBTParser._derive_with_cache_via_derivation_path(self.root, change_path, child_key_derivation_cache, root_path=self.root_path).get_public_key()
        if b"\x51\x20" + seed_public_key.taproot_tweak(tree.hash).xonly() != script_pubkey.data:
            raise InvalidPSBTError(
                f"Output {i} claims this seed at "
                f"{bip32.path_to_str(change_path.derivation)} but its script tree "
                f"contradicts that.",
                code=RejectCode.FORGED_OUTPUT_OWNERSHIP,
            )

        try:
            output_template = self._taproot_tree_template(out, change_path, tree, child_key_derivation_cache)
            num_checked = 0
            for inp, verified in zip(self.psbt.inputs, self.verified_input_derivation_paths):
                if not verified:
                    # Another party's input
                    continue
                if inp.taproot_merkle_root is None:
                    # Our coin has no script tree. Neither should its change.
                    return None
                seed_input_key = PSBTParser._derive_with_cache_via_derivation_path(self.root, verified[0], child_key_derivation_cache, root_path=self.root_path).get_public_key()
                input_tree = taproot_tree.tree_from_leaf_scripts(inp.taproot_scripts, seed_input_key.xonly(), inp.taproot_merkle_root)
                if self._taproot_tree_template(inp, verified[0], input_tree, child_key_derivation_cache) != output_template:
                    return None
                num_checked += 1
        except taproot_tree.TapTreeError as e:
            logger.debug("Output %d's script tree can't be compared with the inputs: %s", i, e)
            return None

        return change_path if num_checked > 0 else None


    def _taproot_tree_template(self, scope: InputScope | OutputScope, internal_path: DerivationPath, tree, child_key_derivation_cache: dict) -> bytes:
        """
        taproot_tree.template for one address. A key is named by where it was proven to
        come from, and by how its branch and index differ from the internal key's: a
        wallet may keep its leaf keys on other branches (<0;1> for one, <2;3> for the
        next), but at the same distance from each other on every address.
        """
        names = {}
        seed_fingerprint = self.master_fingerprint or self.root.my_fingerprint
        for public_key, (_leaf_hashes, derivation_path_obj) in scope.taproot_bip32_derivations.items():
            path = derivation_path_obj.derivation
            if len(path) < 2 or path[-1] >= bip32.HARDENED_INDEX or path[-2] >= bip32.HARDENED_INDEX:
                continue
            source = None
            if derivation_path_obj.fingerprint == seed_fingerprint:
                # Already re-derived (_verify_claimed_derivation_paths)
                source = ("seed", tuple(path[:-2]))
            else:
                for xpub, origin in self.psbt.xpubs.items():
                    if list(origin.derivation) != list(path[:-2]):
                        continue
                    derived = PSBTParser._derive_with_cache_via_indices(xpub, path[-2:], child_key_derivation_cache)
                    if derived.get_public_key().xonly() == public_key.xonly():
                        source = ("xpub", xpub.to_base58())
                        break
            if source is not None:
                name = (*source, path[-2] - internal_path.derivation[-2], path[-1] - internal_path.derivation[-1])
                names[public_key.xonly()] = name
                # Tapscript's version of a pay-to-pubkey-hash leaf
                names[hashes.hash160(public_key.xonly())] = ("hash160", *name)

        return taproot_tree.template(tree, names.get)


    @staticmethod
    def _amount_is_unproven(inp: InputScope) -> bool:
        """
        A segwit v0 input (native or p2sh-wrapped) with no previous transaction: its
        amount is the coordinator's word, and only its own signature commits to it.
        See RiskWarning.UNVERIFIED_INPUT_AMOUNTS. Taproot commits to every input's
        amount, and a legacy input without a previous transaction is already refused.
        """
        if inp.non_witness_utxo is not None or inp.witness_utxo is None:
            return False
        script_type = inp.witness_utxo.script_pubkey.script_type()
        if script_type == "p2sh" and inp.redeem_script is not None:
            script_type = inp.redeem_script.script_type()
        return script_type in ("p2wpkh", "p2wsh")


    def _collect_risk_warnings(self):
        """
        Flag the things a user would want to know before approving, none of
        which make the transaction invalid.
        """
        # RiskWarning.HIGH_FEE is settled at the end of parse(), with is_high_fee, once
        # the change outputs are known.
        self._check_fee_rate()

        if len(self.psbt.inputs) >= 2 and any(
            PSBTParser._amount_is_unproven(inp) for inp in self.psbt.inputs
        ):
            self.risk_warnings.add(RiskWarning.UNVERIFIED_INPUT_AMOUNTS)

        if self.op_return_amount > 0:
            self.risk_warnings.add(RiskWarning.OP_RETURN_BURN)

        if self.unverified_taproot_outputs:
            self.risk_warnings.add(RiskWarning.UNVERIFIED_TAPROOT_OUTPUT)

        if any(c.get("address_index_beyond_window") for c in self.change_data):
            self.risk_warnings.add(RiskWarning.CHANGE_ADDRESS_INDEX_BEYOND_WINDOW)

        for vout in self.psbt.tx.vout:
            if vout.script_pubkey.data and vout.script_pubkey.data[0] == OPCODES.OP_RETURN:
                continue
            if vout.value < DUST_THRESHOLD:
                self.risk_warnings.add(RiskWarning.DUST_OUTPUT)
                break

        # nLockTime is only enforced by consensus if at least one input is
        # non-final; with every sequence at 0xffffffff the field is inert and
        # warning about it would be a false alarm.
        self.locktime_is_enforced = any(
            vin.sequence != SEQUENCE_FINAL for vin in self.psbt.tx.vin
        )

        locktime = self.psbt.tx.locktime or 0
        self.locktime = locktime
        if (self.locktime_is_enforced
                and locktime >= LOCKTIME_TIMESTAMP_THRESHOLD
                and locktime > time.time()):
            # Block-height locktimes are left alone: anti-fee-sniping sets one on
            # every ordinary transaction, and we have no chain tip to compare to.
            self.risk_warnings.add(RiskWarning.FUTURE_LOCKTIME)

        for vin in self.psbt.tx.vin:
            if vin.sequence < RBF_SEQUENCE_CEILING:
                self.risk_warnings.add(RiskWarning.RBF)
                break

        self._check_far_future_locktime(locktime)

        # BIP-68 relative timelocks. For a version 2+ transaction, an input whose
        # sequence has the disable bit clear cannot be spent until a delay has
        # elapsed since the *input* confirmed -- up to 65535 blocks (~15 months)
        # or 65535*512 seconds (~1 year).
        #
        # This has to be called out separately rather than folded into RBF. Any
        # such sequence is below RBF_SEQUENCE_CEILING, so it already trips the RBF
        # check -- and a user told only "replaceable" would have no idea the
        # transaction cannot confirm for a year. Same harm as a future nLockTime,
        # so it interrupts for the same reason.
        if (self.psbt.tx.version or 0) >= 2:
            for vin in self.psbt.tx.vin:
                if vin.sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG:
                    continue
                if vin.sequence & SEQUENCE_LOCKTIME_MASK:
                    self.risk_warnings.add(RiskWarning.RELATIVE_TIMELOCK)
                    break

        # CLTV / CSV inside an output's own script. Only a script the psbt
        # supplies *and* that hashes to the scriptPubKey is read; anything else
        # says nothing about what the output is really locked by.
        vout = self.psbt.tx.vout
        for i, out in enumerate(self.psbt.outputs):
            committed = PSBTParser._committed_output_script(out, vout[i].script_pubkey)
            if committed is not None and PSBTParser._script_has_timelock(committed):
                self.risk_warnings.add(RiskWarning.SCRIPT_TIMELOCK)
                break


    @staticmethod
    def _committed_output_script(out: OutputScope, script_pubkey):
        """The supplied witness or redeem script this output is provably locked by, if any."""
        if out.witness_script is not None:
            wsh = script.p2wsh(out.witness_script).data
            if wsh == script_pubkey.data or script.p2sh(script.Script(wsh)).data == script_pubkey.data:
                return out.witness_script
        if out.redeem_script is not None and script.p2sh(out.redeem_script).data == script_pubkey.data:
            return out.redeem_script
        return None


    @staticmethod
    def _script_ops(data: bytes):
        """
        Yields (opcode, pushed_bytes) for each operation in a script; pushed_bytes is
        None for anything that is not a push. A push that runs past the end of the
        script yields what is there and stops.
        """
        pos = 0
        while pos < len(data):
            op = data[pos]
            pos += 1
            if 0x01 <= op <= 0x4b:
                length = op
            elif op == OPCODES.OP_PUSHDATA1:
                length, pos = int.from_bytes(data[pos:pos + 1], "little"), pos + 1
            elif op == OPCODES.OP_PUSHDATA2:
                length, pos = int.from_bytes(data[pos:pos + 2], "little"), pos + 2
            elif op == OPCODES.OP_PUSHDATA4:
                length, pos = int.from_bytes(data[pos:pos + 4], "little"), pos + 4
            else:
                yield op, None
                continue
            yield op, data[pos:pos + length]
            pos += length


    @staticmethod
    def _script_has_timelock(sc) -> bool:
        """
        Whether a script runs OP_CHECKLOCKTIMEVERIFY or OP_CHECKSEQUENCEVERIFY.
        Walks the opcodes rather than searching the bytes, so a push that happens
        to contain 0xb1 or 0xb2 is not mistaken for one.
        """
        return any(
            op in (OPCODES.OP_CHECKLOCKTIMEVERIFY, OPCODES.OP_CHECKSEQUENCEVERIFY)
            for op, _pushed in PSBTParser._script_ops(sc.data)
        )


    @staticmethod
    def _parse_op_return_payload(script_data: bytes) -> bytes:
        """
        Extracts the data an OP_RETURN output carries, for every way the script can push
        it.

        Script pushes data with a variable-width opcode: opcodes 0x01 through 0x4b are
        themselves the byte count, while OP_PUSHDATA1, 2, and 4 are followed by a 1, 2,
        or 4 byte little-endian length. Bitcoin Core emits the minimal encoding, so a
        payload of 75 bytes or fewer arrives as a direct push. (Slicing at a fixed
        offset, as this used to, dropped the first byte of every short payload.)

        A script may hold more than one push after OP_RETURN. That is unusual but legal,
        and the pushes are concatenated here rather than returned separately, since where
        the encoder chose to break the data into pushes carries no consensus meaning.

        Bitcoin Core treats an OP_RETURN output as nonstandard unless everything after the
        opcode is a push (IsPushOnly: any opcode up to OP_16). Raises InvalidPSBTError
        with RejectCode.MALFORMED_OP_RETURN for a push that runs past the end of the
        script or an opcode that is not a push, since no display of it would be faithful.
        OP_0, OP_1NEGATE, OP_RESERVED, and OP_1 through OP_16 carry no data bytes but
        Core still counts them as pushes, so their opcode bytes are kept as-is. Runes, for
        one, opens every runestone with OP_13. The caller gets raw bytes and decides how
        to render them.
        """
        pushes = []

        # Start after the OP_RETURN opcode itself
        i = 1
        while i < len(script_data):
            opcode = script_data[i]

            if 1 <= opcode <= OPCODES.OP_PUSHDATA_MAX_DIRECT:
                # The opcode is itself the length; no separate length field follows
                length_size = 0
            elif opcode == OPCODES.OP_PUSHDATA1:
                length_size = 1
            elif opcode == OPCODES.OP_PUSHDATA2:
                length_size = 2
            elif opcode == OPCODES.OP_PUSHDATA4:
                length_size = 4
            elif opcode <= OPCODES.OP_16:
                # No data bytes follow; keep the opcode byte itself so it is shown
                pushes.append(script_data[i:i + 1])
                i += 1
                continue
            else:
                # Not a push, so the script cannot be read as OP_RETURN data
                raise InvalidPSBTError(
                    f"OP_RETURN script holds non-push opcode 0x{opcode:02x}",
                    code=RejectCode.MALFORMED_OP_RETURN,
                )

            if length_size == 0:
                length = opcode
            else:
                length_end = i + 1 + length_size
                if length_end > len(script_data):
                    # The length field itself is truncated, so the push size is unknown
                    raise InvalidPSBTError(
                        "OP_RETURN push length field is truncated",
                        code=RejectCode.MALFORMED_OP_RETURN,
                    )
                length = int.from_bytes(script_data[i + 1:length_end], "little")

            data_start = i + 1 + length_size
            data_end = data_start + length
            if data_end > len(script_data):
                # The push claims more data than the script carries
                raise InvalidPSBTError(
                    f"OP_RETURN push declares {length} bytes but only {len(script_data) - data_start} remain",
                    code=RejectCode.MALFORMED_OP_RETURN,
                )

            pushes.append(script_data[data_start:data_end])
            i = data_end

        return b"".join(pushes)


    @staticmethod
    def trim(tx):
        trimmed_psbt = psbt.PSBT(tx.tx)
        for i, inp in enumerate(tx.inputs):
            if inp.final_scriptwitness:
                # Taproot sign; trim to only final_scriptwitness
                # From BIP-371 and BIP-174, once final script witness is populated
                # it contains all necessary signatures
                trimmed_psbt.inputs[i].final_scriptwitness = inp.final_scriptwitness
            else:
                trimmed_psbt.inputs[i].partial_sigs = inp.partial_sigs

        return trimmed_psbt


    @staticmethod
    def sig_count(tx):
        cnt = 0
        for i, inp in enumerate(tx.inputs):
            if inp.final_scriptwitness is not None:
                # Taproot sign
                cnt += 1
            else:
                cnt += len(list(inp.partial_sigs.keys()))

        return cnt


    @staticmethod
    def _get_script_type(scope, scriptpubkey) -> str:
        """Like script_type(), but tells nested segwit p2sh apart from legacy p2sh"""
        script_type = scriptpubkey.script_type()
        # p2sh can be either legacy multisig, or nested segwit multisig
        # or nested segwit singlesig
        if script_type == "p2sh":
            if scope.witness_script is not None:
                script_type = "p2sh-p2wsh"
            elif (
                scope.redeem_script is not None
                and scope.redeem_script.script_type() == "p2wpkh"
            ):
                script_type = "p2sh-p2wpkh"
        return script_type


    @staticmethod
    def _get_policy(scope, scriptpubkey, xpubs, child_key_derivation_cache: dict | None):
        """Parse scope and get policy"""
        # we don't know the policy yet, let's parse it
        script_type = PSBTParser._get_script_type(scope, scriptpubkey)
        policy = {"type": script_type}

        # expected multisig
        # TODO: rename this local. It shadows the embit `script` module for the rest of
        # this function, so script.p2wsh() and the other constructors are unreachable.
        script = None
        if script_type:
            if "p2wsh" in script_type and scope.witness_script is not None:
                script = scope.witness_script

            elif "p2sh" == script_type and scope.redeem_script is not None:
                script = scope.redeem_script

            if script is not None:
                # A scope may carry a redeem/witness script that isn't multisig at
                # all -- a coordinator quirk on ordinary outputs, or an attacker
                # feeding us arbitrary bytes. Either way it must not abort the
                # parse; the scope just isn't multisig.
                try:
                    m, n, pubkeys = PSBTParser._parse_multisig(script)
                except (ValueError, EmbitError) as e:
                    logger.debug("Scope script is not multisig: %s", e)
                    return policy

                # check pubkeys are derived from cosigners
                try:
                    cosigners = PSBTParser._get_valid_cosigners(pubkeys, scope.bip32_derivations, xpubs, child_key_derivation_cache)
                    policy.update({"m": m, "n": n, "cosigners": cosigners})
                except (PSBTUnresolvedCosigners, PSBTMixedPathScript):
                    # We either could not resolve the cosigners or withheld them, so the
                    # policy carries only the m-of-n that the script itself provides.
                    # Anything else is a bug in the check itself, and fails closed by
                    # propagating rather than reading as "no xpubs supplied".
                    policy.update({"m": m, "n": n})

        return policy


    def _is_change_candidate(self, out: OutputScope, out_policy: dict) -> bool:
        """
        Determines whether an output is worth the full ownership check in _parse_outputs.

        Returns True if the output's policy has the same "shape" as the inputs' policy:
        the script type, plus m-of-n for multisig.

        One outlier: Nested single sig (p2sh-p2wpkh). Its scriptPubKey is a p2sh hash of
        its redeem script, but per BIP-174 the redeem script itself is optional.
        When it is omitted, the output is superficially indistinguishable from plain p2sh.
        If the inputs are p2sh-p2wpkh, then such an output would fail the policy
        comparison test (p2sh != p2sh-p2wpkh) when it may have actually been possible to
        verify it as our change.

        So instead, when a p2sh output could be our own nested single sig change we let it
        through and leave it to the rebuild process to verify if the output really is our
        change.

        Note: A multisig's input or output policy can also include the cosigners if
        they're supplied in the global xpubs. Those are never authoritative here, and
        comparing them would let a psbt decide which of its own outputs get verified:
          * One misannotated derivation path would make that output's cosigners fail
            to resolve.
          * The output's missing cosigners would mean that it would not match the inputs'
            cosigners.
          * End result: the output would not be considered a change candidate and would
            not go through the same scrutiny that change candidates do.

        Shape comes from the scriptPubKey and the supplied script, and the caller proves
        ownership rather than assuming it.
        """
        # The outlier: a single sig p2sh output when the inputs are p2sh-p2wpkh.
        if (
            self.policy["type"] == "p2sh-p2wpkh"    # Input is nested single sig
            and out_policy["type"] == "p2sh"        # Output parses as plain p2sh
            and out.redeem_script is None           # Output omits its redeem script
        ):
            return True

        # Script-hash inputs that aren't multisig (a timelock around one key, say) have no
        # shape to compare beyond the script type, and no keys to look for in an output's
        # script. Most payments to such an address don't supply the script at all. The
        # output is a payment; any claim it makes on this seed was already held to its
        # script in _verify_output_claims_match_scripts.
        if self.policy["type"] in ("p2wsh", "p2sh-p2wsh", "p2sh") and "m" not in self.policy:
            return False

        # All other outputs must have the same policy shape as the inputs
        for field in ("type", "m", "n"):
            if out_policy.get(field) != self.policy.get(field):
                return False
        return True


    @staticmethod
    def _build_singlesig_script(policy_type: str, public_key: PublicKey) -> script.Script:
        """
        Builds the scriptPubKey that pays public_key under the given single-sig
        policy_type.
        """
        if policy_type == "p2pkh":
            return script.p2pkh(public_key)

        if policy_type == "p2sh-p2wpkh":
            return script.p2sh(script.p2wpkh(public_key))

        if policy_type == "p2wpkh":
            return script.p2wpkh(public_key)

        if policy_type == "p2tr":
            return script.p2tr(public_key)

        # Shouldn't be able to reach here. Just a guard against a future developer calling
        # this with invalid args.
        raise RuntimeError(f"Not a single-sig script type: {policy_type}")


    @staticmethod
    def _parse_multisig(multisig_script):
        """Takes a script and extracts m,n and pubkeys from it"""
        # OP_m <len:pubkey> ... <len:pubkey> OP_n OP_CHECKMULTISIG
        # check min size
        if len(multisig_script.data) < 37 or multisig_script.data[-1] != 0xAE:
            raise ValueError("Not a multisig script")
        m = multisig_script.data[0] - 0x50
        if m < 1 or m > 16:
            raise ValueError("Invalid multisig script")
        n = multisig_script.data[-2] - 0x50
        if n < m or n > 16:
            raise ValueError("Invalid multisig script")
        s = BytesIO(multisig_script.data)
        # drop first byte
        s.read(1)
        # read pubkeys
        pubkeys = []
        for i in range(n):
            char = s.read(1)
            if char != b"\x21":
                raise ValueError("Invlid pubkey")
            pubkeys.append(ec.PublicKey.parse(s.read(33)))
        # check that nothing left
        if s.read() != multisig_script.data[-2:]:
            raise ValueError("Invalid multisig script")
        return m, n, pubkeys


    @staticmethod
    def _multisig_script_contains_key(multisig_script: script.Script, public_key: PublicKey) -> bool:
        """
        Determines whether multisig_script includes the provided public_key.
        """
        m, n, pubkeys = PSBTParser._parse_multisig(multisig_script)
        return any(pubkey.sec() == public_key.sec() for pubkey in pubkeys)


    @staticmethod
    def _derive_with_cache_via_indices(parent_key: bip32.HDKey, derivation_path: List[int], child_key_derivation_cache: dict | None = None) -> bip32.HDKey:
        """
        Derives the key that sits at the given derivation path below parent_key, reusing
        any levels along the way that have already been derived during this parse.

        A derivation path is traversed one level at a time, and two derivation paths that
        begin the same way share those opening levels. Each level reached is stored in the
        cache, so a later derivation running through that level picks it up instead of
        deriving it a second time.

        Entries are keyed on (id(parent_key), derivation_path_so_far), the path traversed
        down from that parent to reach this point. id() is the Python built-in for an
        object's identity; the parent belongs in the key because a multisig parse runs
        these same derivations below each cosigner's xpub in turn.

        Each entry also holds on to the parent it was derived from. id() is only the
        object's address, which Python is free to hand to a new object once the original
        is released. Keeping the parent means its address cannot be reused for as long as
        the entry it belongs to is alive.

        Keying on the parent's fingerprint was rejected: four bytes is small enough for a
        malicious coordinator to grind a deliberate collision, and the cosigner xpubs come
        from the psbt.

        The cache stops accepting new levels at MAX_CACHED_DERIVATIONS.
        """
        if child_key_derivation_cache is None:
            return parent_key.derive(derivation_path)

        derived_key = parent_key
        derivation_path_so_far = ()

        # Traverse the derivation path...
        for index in derivation_path:
            derivation_path_so_far += (index,)
            cache_key = (id(parent_key), derivation_path_so_far)
            cached_entry = child_key_derivation_cache.get(cache_key)
            if cached_entry is None:
                # First time deriving this level. Do the work to derive this level's child
                # and store it in the cache.
                already_derived = derived_key.child(index)
                if len(child_key_derivation_cache) < PSBTParser.MAX_CACHED_DERIVATIONS:
                    # Parent must also be stored to keep its id() from being reused
                    child_key_derivation_cache[cache_key] = (parent_key, already_derived)
            else:
                cached_parent, already_derived = cached_entry
            derived_key = already_derived
        return derived_key


    @staticmethod
    def _derive_with_cache_via_derivation_path(parent_key: bip32.HDKey, derivation_path: DerivationPath, child_key_derivation_cache: dict | None = None, root_path: List[int] | None = None) -> bip32.HDKey:
        """
        _derive_with_cache_via_indices for a psbt entry: derives at the entry's full
        derivation path below parent_key.

        The DerivationPath.fingerprint is completely ignored; this function allows for
        deriving a key even when it's known that the fingerprint doesn't match (e.g. to
        catch a false claim).

        The entry's path is always measured from the master key. When parent_key is not
        the master (a smartcard's account-level xpub), root_path names where it sits and
        that many leading levels are dropped before deriving. See PSBTParser.root_path.
        """
        indices = derivation_path.derivation
        if root_path:
            indices = indices[len(root_path):]
        return PSBTParser._derive_with_cache_via_indices(parent_key, indices, child_key_derivation_cache)


    @staticmethod
    def _get_valid_cosigners(pubkeys, derivations, xpubs, child_key_derivation_cache: dict | None):
        """
        Traces every key in a multisig script back to the global xpub it was derived
        from, then returns the xpubs as a sorted list of base58 strings.

        Args:
          * pubkeys: The keys that actually appear in the script (the witness script for
            segwit; the redeem script for legacy p2sh). One per cosigner.
          * derivations: (embit's bip32_derivations) Each pubkey's claimed fingerprint
            and full derivation path (e.g. m/48'/0'/0'/2'/1/5).
          * xpubs: the global xpubs, each with its claimed account-level path.

        All three are the coordinator's claims, so each pubkey's claimed path is checked
        by deriving it from an xpub at the matching account path. That proves the xpubs
        derive the script's keys and nothing more: who the xpubs belong to is unknown.
        Sorted so two scripts holding one wallet's keys in a different order resolve the
        same.

        Raises instead of returning a partial list. Neither exception is an error (the
        psbt fields involved are optional); they make the caller handle the case:
          * PSBTUnresolvedCosigners: a key doesn't trace back to an xpub, or sits at a
            hardened branch or address index (which no xpub can derive).
          * PSBTMixedPathScript: the keys are at different branches or address indices.
            BIP-383 requires the shared address index and BIP-45 the shared branch; no
            standard wallet derives such a script, and returning its cosigners would let
            an output paying one match the inputs' cosigners and pass as change.
        """
        # Early-out if the optional data is omitted. Not actually an error: raising is
        # how this function reports that a complete cosigner list can't be built.
        if not xpubs:
            raise PSBTUnresolvedCosigners("No global xpubs supplied")
        if not derivations:
            raise PSBTUnresolvedCosigners("No derivation paths supplied")

        cosigners = []
        shared_branch_and_address_index = None
        for pubkey in pubkeys:
            # For each pubkey, get the claimed fingerprint and full derivation path
            if pubkey not in derivations:
                raise PSBTUnresolvedCosigners("Missing derivation path")
            der = derivations[pubkey]

            # The last two indices are the branch and address index; must be the same for
            # every key.
            branch_and_address_index = der.derivation[-2:]
            if shared_branch_and_address_index is None:
                shared_branch_and_address_index = branch_and_address_index
            elif branch_and_address_index != shared_branch_and_address_index:
                raise PSBTMixedPathScript("Keys at different branches or address indices")

            # An xpub can only derive non-hardened children
            for index in branch_and_address_index:
                if index >= bip32.HARDENED_INDEX:
                    raise PSBTUnresolvedCosigners("Key at a hardened branch or address index")

            # Scan the xpubs for one whose derivation path matches the claim.
            for xpub in xpubs:
                origin_der = xpubs[xpub]
                # The full derivation path goes two indices deeper than the xpub's so we
                # omit those last two when comparing.
                if origin_der.derivation == der.derivation[:-2]:
                    derived_key = PSBTParser._derive_with_cache_via_indices(xpub, der.derivation[-2:], child_key_derivation_cache)
                    if derived_key.key == pubkey:
                        # Append as strings so they can be sorted and compared
                        cosigners.append(xpub.to_base58())
                        break

        # Every key in the script has to trace back to an xpub for the result to mean
        # anything.
        if len(cosigners) != len(pubkeys):
            raise PSBTUnresolvedCosigners("Could not resolve every cosigner")
        return sorted(cosigners)


    @staticmethod
    def _multisig_script_has_sorted_keys(multisig_script: script.Script) -> bool:
        """
        Returns True if multisig_script's keys are in BIP-67 order: sorted by their
        compressed serialization, the order a sortedmulti() descriptor derives.
        """
        m, n, pubkeys = PSBTParser._parse_multisig(multisig_script)
        secs = [pubkey.sec() for pubkey in pubkeys]
        return secs == sorted(secs)


    @staticmethod
    def get_input_fingerprints(psbt: PSBT) -> List[str]:
        """
            Exctracts the fingerprint from each input's derivation path.

            TODO: It's unclear if these derivations/fingerprints would ever be missing.
            Research on PSBT standard and known wallet coordinator implementations
            needed.
        """
        fingerprints = set()
        for input in psbt.inputs:
            for pub, derivation_path in input.bip32_derivations.items():
                fingerprints.add(hexlify(derivation_path.fingerprint).decode())

            for pub, (leaf_hashes, derivation_path) in input.taproot_bip32_derivations.items():
                # TODO: Support spends from leaves; depends on support in embit
                if len(leaf_hashes) > 0:
                    raise Exception("Signing script path spends is not yet implemented")
                fingerprints.add(hexlify(derivation_path.fingerprint).decode())
        return list(fingerprints)


    @staticmethod
    def wif_can_sign_any_input(psbt: PSBT, wif_key) -> bool:
        """
            Returns True if a raw private key controls any input of this psbt.

            A WIF has no BIP32 tree, so the fingerprint routing that steers seeds finds
            nothing to match -- and the psbt an Electrum watch-only single-address wallet
            exports carries no derivation fields at all, so there is nothing to match
            against either. Both facts made ``has_matching_input_fingerprint`` answer
            False for keys that sign the transaction perfectly well.

            The test applied here is the one embit's ``PSBT.sign_with`` itself uses: the
            key's pubkey, or its hash160, appearing in the input's script. Taproot is
            checked against the input's declared internal key, since a p2tr scriptPubkey
            holds the *tweaked* output key rather than the one we hold.

            Like has_matching_input_fingerprint this is only a routing hint. It verifies
            nothing; real verification happens once the key reaches a PSBTParser.
        """
        try:
            pub = wif_key.privkey.get_public_key()
        except Exception:
            return False

        sec = pub.sec()
        pkh = hashes.hash160(sec)
        xonly = pub.xonly()

        for inp in psbt.inputs:
            internal_key = getattr(inp, "taproot_internal_key", None)
            if internal_key is not None:
                try:
                    if internal_key.xonly() == xonly:
                        return True
                except Exception:
                    pass

            script_obj = inp.witness_script or inp.redeem_script
            if script_obj is None:
                utxo = None
                try:
                    utxo = inp.utxo
                except Exception:
                    utxo = None
                if utxo is None:
                    continue
                script_obj = utxo.script_pubkey

            data = getattr(script_obj, "data", None)
            if not data:
                continue
            if sec in data or pkh in data:
                return True

        return False


    @staticmethod
    def has_matching_input_fingerprint(
        psbt: PSBT,
        seed: Seed | None = None,
        network: str = SettingsConstants.MAINNET,
        *,
        root: bip32.HDKey | None = None,
    ):
        """
            Extracts the claimed fingerprint from each psbt input. Returns True if any
            match the provided seed.

            This is merely a routing hint to help the user select a seed that looks like
            it should be able to sign the psbt; it verifies nothing. Actual verification
            only begins once a seed has been selected and passed into a PSBTParser
            instance.
        """
        if seed is not None:
            seed_fingerprint = seed.get_fingerprint(network)
        elif root is not None:
            seed_fingerprint = hexlify(root.child(0).fingerprint).decode()
        else:
            return False

        def check_fingerprint_match(public_key: PublicKey, derivation_path_obj: DerivationPath, is_taproot: bool):
            """Check fingerprint match with missing fingerprint fallback"""

            # If exact fingerprint match
            if hexlify(derivation_path_obj.fingerprint).decode() == seed_fingerprint:
                return True

            # Missing fingerprint fallback
            if derivation_path_obj.fingerprint == b"\x00\x00\x00\x00":
                try:
                    if root is not None:
                        fallback_root = root
                    else:
                        # Use get_root() so seed types without seed_bytes (e.g.
                        # XprvSeed) work instead of crashing on from_seed(None).
                        if hasattr(seed, "get_root"):
                            fallback_root = seed.get_root(network)
                        else:
                            fallback_root = bip32.HDKey.from_seed(seed.seed_bytes, version=NETWORKS[SettingsConstants.map_network_to_embit(network)]["xprv"])
                    # fallback_root, not root: the caller may have passed no root at
                    # all, in which case the master key was just derived from the seed
                    # above.
                    return PSBTParser.seed_owns_pubkey(fallback_root, derivation_path_obj.derivation, public_key, child_key_derivation_cache=None, is_taproot=is_taproot)
                except Exception as e:
                    logger.debug("Fingerprint fallback derive failed: %s", e, exc_info=True)
            return False

        # Check all derivations in all inputs
        for input in psbt.inputs:
            # Check regular BIP32 derivations
            for public_key, derivation_path_obj in input.bip32_derivations.items():
                if check_fingerprint_match(public_key, derivation_path_obj, is_taproot=False):
                    return True

            # Check Taproot derivations
            for public_key, (leaf_hashes, derivation_path_obj) in input.taproot_bip32_derivations.items():
                if check_fingerprint_match(public_key, derivation_path_obj, is_taproot=True):
                    return True

        return False


    @staticmethod
    def seed_owns_pubkey(root: bip32.HDKey, claimed_derivation_path: List[int], public_key: PublicKey, child_key_derivation_cache: dict | None, is_taproot: bool = False, root_path: List[int] | None = None) -> bool:
        """
        Returns True if the signing seed (root) really does derive public_key at
        claimed_derivation_path.

        This is the canonical ownership check. The fingerprint a psbt or a descriptor
        carries alongside a key is metadata that whoever wrote the file chose, so it can
        say anything. Ownership is established here and only here, by deriving the key
        again from the seed and comparing the actual key material.

        claimed_derivation_path is always the psbt's full path, measured from the master
        key. `root` need not be the master key: a smartcard exports an account-level xpub
        and nothing below it, so root_path names where that xpub sits and the leading
        levels are dropped before deriving. See PSBTParser.root_path.
        """
        if root_path:
            if list(claimed_derivation_path[:len(root_path)]) != list(root_path):
                # The claim starts somewhere this root cannot reach, so this root
                # derives nothing at that path and owns nothing there.
                return False
            claimed_derivation_path = claimed_derivation_path[len(root_path):]

        derived_public_key = PSBTParser._derive_with_cache_via_indices(root, claimed_derivation_path, child_key_derivation_cache).get_public_key()

        if is_taproot:
            # A psbt carries a taproot key as its bare 32-byte x coordinate, but embit
            # rebuilds a full key from it by just assuming even parity. The key derived
            # from the seed carries its real parity, so a naive full-key comparison
            # succeeds only when that real parity happens to be even, wrongly rejecting
            # roughly half of the keys this seed genuinely owns. Only the x coordinate is
            # real information: compare x-only.
            return derived_public_key.xonly() == public_key.xonly()

        # For ecdsa the parity byte IS part of the identity, so compare the full key.
        # This is deliberately stricter than embit, whose sign_with compares x-only even
        # for ecdsa. embit would sign a psbt whose entry names the parity-flipped twin of
        # our real key. The flipped key is still one this seed does NOT derive, and the
        # signature embit produces under it is one no standard finalizer can use. So this
        # extra strictness only rejects transactions that could never actually complete.
        return derived_public_key == public_key


    @staticmethod
    def _get_seed_derivation_paths(scope: InputScope | OutputScope, root: bip32.HDKey, child_key_derivation_cache: dict, seed_fingerprint: bytes, root_path: List[int] | None = None) -> List[DerivationPath]:
        """
        Scans the derivation path(s) in the provided input or output scope to determine
        which, if any, are provably derived from the signing seed (for multisig a path is
        provided per key; if the seed is part of the multisig, one of the n paths will
        match). Returns every verified DerivationPath entry, in the order the psbt lists
        them. An input or output that does not claim any of our keys yields an empty list.

        Every key in the scope that claims this seed's fingerprint is re-derived and
        checked. A claim that does not hold up raises InvalidPSBTError with
        RejectCode.FORGED_[OUTPUT|INPUT]_OWNERSHIP. This includes fingerprint collisions
        (two different keys with the same 4-byte fingerprint):
        * On the output side, a collision is considered an attack.
        * On the input side it is merely disallowed because it is unsignable by embit.

        seed_fingerprint is passed in rather than read off `root`, because `root` is not
        always the master key: with a smartcard it is an account-level xpub whose own
        fingerprint is not the one the psbt names. See PSBTParser.master_fingerprint.

        One edge case: A scope may carry more than one entry that verifies against this
        seed.
          * Foolish as it may be, a multisig could honestly use this seed in two cosigner
            slots, each at its own derivation path.
          * More importantly: a malicious psbt could list a second claim of ours as a
            decoy, at a path our seed really does derive but whose key the committed
            script has no use for.

        This function only checks and returns the DerivationPath entry for each key that
        derives from our seed. What those entries mean for the psbt is determined
        elsewhere.

        The path itself is still whatever the psbt supplied: it can be any length or
        shape, since any path that derives from the seed will pass. Whether the path is
        one the user's wallet would ever look at is a separate question.
        """
        verified_derivation_paths = []

        def _check_claim(public_key: PublicKey, derivation_path_obj: DerivationPath, is_taproot: bool):
            if derivation_path_obj.fingerprint != seed_fingerprint:
                # Claims to belong to some other key. Nothing to prove or disprove here.
                return

            if not PSBTParser.seed_owns_pubkey(root, derivation_path_obj.derivation, public_key, child_key_derivation_cache, is_taproot=is_taproot, root_path=root_path):
                code = (RejectCode.FORGED_INPUT_OWNERSHIP if isinstance(scope, InputScope) else RejectCode.FORGED_OUTPUT_OWNERSHIP)
                raise InvalidPSBTError(
                    f"Key at {bip32.path_to_str(derivation_path_obj.derivation)} claims this seed's fingerprint but does not derive from it",
                    code=code,
                )

            verified_derivation_paths.append(derivation_path_obj)

        # Note that both loops check EVERY claim
        for public_key, derivation_path_obj in scope.bip32_derivations.items():
            _check_claim(public_key, derivation_path_obj, is_taproot=False)

        for public_key, (leaf_hashes, derivation_path_obj) in scope.taproot_bip32_derivations.items():
            # TODO: Support keys in taptree leaves
            _check_claim(public_key, derivation_path_obj, is_taproot=True)

        return verified_derivation_paths


    def _verify_claimed_derivation_paths(self, child_key_derivation_cache: dict):
        """
        Verifies every derivation path entry that claims this seed's fingerprint. The
        result, stored in verified_[input|output]_derivation_paths, is the list of
        verified DerivationPath entries for each input/output scope (empty where no entry
        claimed this seed).

        The coordinator-supplied fingerprints cannot be trusted as-is. We must derive and
        verify the ownership of each one that claims to belong to this seed.

        Outputs are verified before inputs; a false claim on an output (e.g. fake-change
        forgery) is likely an attack whereas a false claim on an input is merely
        unsignable.

        Raises InvalidPSBTError with RejectCode.FORGED_[OUTPUT|INPUT]_OWNERSHIP on the
        first false claim detected.

        Does nothing when there is no BIP32 tree to derive against -- WIF / BIP38
        signing, or a seedless multisig pre-parse. Both lists stay empty, which
        _reject_if_seed_cannot_sign reads as "no evidence expected" rather than as
        "no ownership found".
        """
        if not self.can_verify_derivations:
            return

        seed_fingerprint = self.master_fingerprint or self.root.my_fingerprint

        self.verified_output_derivation_paths = [
            PSBTParser._get_seed_derivation_paths(out, self.root, child_key_derivation_cache, seed_fingerprint, self.root_path)
            for out in self.psbt.outputs
        ]

        # A false claim on an input can't cost funds (embit re-derives and won't sign),
        # so it is held, and the input is left with no claims on this seed.
        self.verified_input_derivation_paths = []
        for inp in self.psbt.inputs:
            try:
                paths = PSBTParser._get_seed_derivation_paths(inp, self.root, child_key_derivation_cache, seed_fingerprint, self.root_path)
            except InvalidPSBTError as e:
                if e.code != RejectCode.FORGED_INPUT_OWNERSHIP:
                    raise
                self.held_input_findings.append(e)
                paths = []
            self.verified_input_derivation_paths.append(paths)


    def _hold_finding(self, scope_index: int, is_input: bool, finding: InvalidPSBTError):
        """Holds a finding and sets the scope's claims on this seed aside."""
        if is_input:
            self.held_input_findings.append(finding)
            self.verified_input_derivation_paths[scope_index] = []
        else:
            self.held_output_findings.append(finding)
            if scope_index not in self.held_output_indices:
                self.held_output_indices.append(scope_index)
            if scope_index < len(self.verified_output_derivation_paths):
                self.verified_output_derivation_paths[scope_index] = []


    def _reject_if_seed_cannot_sign(self):
        """
        Rejects the psbt when none of its inputs rely on a key derived by this seed.

        We detect it here, early, so the psbt can be rejected without sending the user
        through the full verification flow only for signing to fail at the end anyway.

        (embit's sign_with is marginally more permissive: it also signs an input whose
        script names the master key directly, with no derivation. That runs against how HD
        wallets are built. The master key is a derivation root, not a spending key, so no
        standard wallet produces such a psbt. We deliberately ignore this case.

        Similarly, it's not worth the effort to verify that each key is included in its
        input's script. A psbt that excludes a key in that way would be nonsensical but
        harmless: the excluded key cannot spend the input, so nothing of this seed's is
        at risk.)

        Skipped when there is no BIP32 tree to derive against, because then nothing was
        verified and an empty result is not evidence of absence. WIF / BIP38 signing
        matches its key against the input script in _parse_inputs instead.
        """
        if not self.can_verify_derivations:
            return

        # An input names a key at a derivation path and _verify_claimed_derivation_paths
        # proved the seed derives it (single-sig: one such key; multisig: one per
        # cosigner, ours among them). One verified input path is enough for the psbt to
        # be signable.
        for verified_derivation_paths in self.verified_input_derivation_paths:
            if len(verified_derivation_paths) > 0:
                return

        if self.held_input_findings or self.held_output_findings:
            # The held finding is the one to report rather than "wrong seed". parse()
            # raises it once the outputs have been read.
            return

        # There's nothing for this seed to sign
        raise InvalidPSBTError(
            "None of the inputs in this transaction are controlled by this seed.",
            code=RejectCode.SEED_CANNOT_SIGN,
        )


    @staticmethod
    def is_change_branch(derivation_path: List[int]) -> bool:
        """
        Returns True if the next-to-last element of the derivation path is the change
        branch (1).
        """
        return len(derivation_path) >= 2 and derivation_path[-2] == 1


    def _seed_claims(self, scope: InputScope | OutputScope) -> tuple[list, list]:
        """
        The (ecdsa, taproot) claims in a scope that name this seed's fingerprint.
        Taproot entries are (pubkey, leaf_hashes).
        """
        seed_fingerprint = self.master_fingerprint or self.root.my_fingerprint
        ecdsa = [pub for pub, d in scope.bip32_derivations.items()
                 if d.fingerprint == seed_fingerprint]
        taproot = [(pub, leaf_hashes) for pub, (leaf_hashes, d) in scope.taproot_bip32_derivations.items()
                   if d.fingerprint == seed_fingerprint]
        return ecdsa, taproot


    def _verify_claim_shapes(self):
        """
        Refuses claims that are each individually true but could not all be true
        of one honest wallet's scope.

        Runs after _verify_claimed_derivation_paths, so every claim here already
        re-derives from the seed; a claim that does not is reported as forged
        rather than as mis-shaped.

        * MIXED_DERIVATION_MAPS: a scope with entries in both the ecdsa and the
          taproot derivation maps. A script is one or the other. (Upstream's rule,
          which refuses the combination whoever the entries name; the fork used to
          refuse it only when both named this seed.)
        * SURPLUS_DERIVATIONS: a single-key output naming this seed more than
          once. Only one of those keys can be the one the script pays, so the
          rest are decoys for a checker that reads only the first entry.
        * UNSUPPORTED_DERIVATION_PATH: a claim on this seed's master key (the empty
          path), or on an input a one-level path. No wallet spends or receives there,
          and embit would sign an input built on the master key.
        """
        if not self.can_verify_derivations:
            return

        vout = self.psbt.tx.vout
        scopes = [(i, out, vout[i].script_pubkey) for i, out in enumerate(self.psbt.outputs)]
        scopes += [(i, inp, None) for i, inp in enumerate(self.psbt.inputs)]

        for scope_index, scope, script_pubkey in scopes:
            try:
                self._verify_scope_claim_shape(scope, script_pubkey)
            except InvalidPSBTError as e:
                # None of these is graded as an attack by upstream, which holds them.
                # (The fork shows MIXED_DERIVATION_MAPS and SURPLUS_DERIVATIONS as
                # dire warnings; held, an attack found later still outranks them.)
                self._hold_finding(scope_index, isinstance(scope, InputScope), e)


    def _verify_scope_claim_shape(self, scope: InputScope | OutputScope, script_pubkey):
        """_verify_claim_shapes for one scope; raises its finding."""
        ecdsa, taproot = self._seed_claims(scope)
        if scope.bip32_derivations and scope.taproot_bip32_derivations:
            raise InvalidPSBTError(
                "A transaction entry declares both ecdsa and taproot derivation paths.",
                code=RejectCode.MIXED_DERIVATION_MAPS,
            )

        seed_fingerprint = self.master_fingerprint or self.root.my_fingerprint
        is_input = isinstance(scope, InputScope)
        claimed_paths = [d.derivation for d in scope.bip32_derivations.values() if d.fingerprint == seed_fingerprint]
        claimed_paths += [d.derivation for _, d in scope.taproot_bip32_derivations.values() if d.fingerprint == seed_fingerprint]
        for derivation in claimed_paths:
            if len(derivation) == 0:
                raise InvalidPSBTError(
                    "The psbt claims this seed's master key, which is not a spending key.",
                    code=RejectCode.UNSUPPORTED_DERIVATION_PATH,
                )
            if len(derivation) == 1 and is_input:
                raise InvalidPSBTError(
                    f"Input claims this seed at {bip32.path_to_str(derivation)}, a path too short for a wallet.",
                    code=RejectCode.UNSUPPORTED_DERIVATION_PATH,
                )

        if script_pubkey is None:
            return

        script_type = PSBTParser._get_script_type(scope, script_pubkey)
        is_single_key = script_type in ("p2pkh", "p2wpkh", "p2sh-p2wpkh")
        key_path_claims = [pub for pub, leaf_hashes in taproot if not leaf_hashes]
        if (is_single_key and len(ecdsa) > 1) or (script_type == "p2tr" and len(key_path_claims) > 1):
            raise InvalidPSBTError(
                "A single-key output names more than one of this seed's keys.",
                code=RejectCode.SURPLUS_DERIVATIONS,
            )


    @staticmethod
    def _output_commits_to_key(out: OutputScope, script_pubkey, public_key) -> bool | None:
        """
        Whether an output's scriptPubKey is locked to `public_key`. None when the
        psbt does not carry enough to tell (a script-hash output with no script
        supplied), which is left to the rest of the parse to judge.

        The output-side counterpart of _input_commits_to_key.
        """
        sec = public_key.sec()
        script_type = script_pubkey.script_type()

        if script_type == "p2wpkh":
            return script.p2wpkh(public_key).data == script_pubkey.data
        if script_type == "p2pkh":
            return script.p2pkh(public_key).data == script_pubkey.data
        if script_type == "p2wsh":
            if out.witness_script is None:
                return None
            return (script.p2wsh(out.witness_script).data == script_pubkey.data
                    and sec in out.witness_script.data)
        if script_type == "p2sh":
            if script.p2sh(script.p2wpkh(public_key)).data == script_pubkey.data:
                return True
            redeem = out.redeem_script
            if redeem is None:
                return None
            if script.p2sh(redeem).data != script_pubkey.data:
                return False
            if redeem.script_type() == "p2wsh":
                witness = out.witness_script
                return (witness is not None
                        and script.p2wsh(witness).data == redeem.data
                        and sec in witness.data)
            if redeem.script_type() == "p2wpkh":
                # Wraps a single key, and the check above showed it isn't this one.
                return False
            return sec in redeem.data
        return None


    def _verify_output_claims_match_scripts(self):
        """
        Refuses an output whose derivation names one of this seed's keys when the
        output's script is not locked to that key.

        _verify_claimed_derivation_paths proves the key is ours. That is only half
        of an ownership claim: a psbt can annotate a stranger's output with a
        genuine key and path of ours, and the key check alone passes it. Such an
        output is not labelled change (the script comparison in _parse_outputs
        fails), so it would be shown as an ordinary payment with no hint that the
        psbt tried to pass it off as ours.

        Taproot claims are not checked here. A key-path claim can still sit under a script
        tree, so a mismatch alone is not proof of a lie. _match_taproot_tree_change checks
        them when the psbt supplies the tree; otherwise such outputs are never labelled
        change.
        """
        if not self.can_verify_derivations:
            return

        vout = self.psbt.tx.vout
        for i, out in enumerate(self.psbt.outputs):
            if i in self.held_output_indices:
                continue
            ecdsa, _taproot = self._seed_claims(out)
            for public_key in ecdsa:
                if PSBTParser._output_commits_to_key(out, vout[i].script_pubkey, public_key) is False:
                    raise InvalidPSBTError(
                        f"Output {i} is annotated with one of this seed's keys, "
                        f"but its script pays a different key.",
                        code=RejectCode.FORGED_OUTPUT_OWNERSHIP,
                    )


    def _reject_mislabeled_outputs(self, child_key_derivation_cache: dict):
        """
        Refuses an output whose derivation names a foreign fingerprint on a key this
        seed actually derives at that path.

        The mirror image of FORGED_OUTPUT_OWNERSHIP: there the psbt claims a key of
        someone else's is ours; here it claims a key of ours is someone else's. The
        second costs nothing directly, but it is still the psbt misdescribing who owns
        its outputs, and ownership is decided by re-derivation in both directions.

        All-zero fingerprints were already filled in by _fill_missing_fingerprints, so
        an xpub imported without its fingerprint (issue #359) does not land here.
        """
        if not self.can_verify_derivations:
            return

        seed_fingerprint = self.master_fingerprint or self.root.my_fingerprint
        for i, out in enumerate(self.psbt.outputs):
            if i in self.held_output_indices:
                continue
            claims = [(pub, d, False) for pub, d in out.bip32_derivations.items()]
            claims += [(pub, d, True) for pub, (_, d) in out.taproot_bip32_derivations.items()]
            for public_key, derivation_path_obj, is_taproot in claims:
                if derivation_path_obj.fingerprint == seed_fingerprint:
                    continue
                try:
                    ours = PSBTParser.seed_owns_pubkey(
                        self.root, derivation_path_obj.derivation, public_key,
                        child_key_derivation_cache, is_taproot=is_taproot,
                        root_path=self.root_path,
                    )
                except Exception as e:
                    # e.g. a hardened step below an account-level xpub root
                    logger.debug("Could not derive %s: %s", derivation_path_obj.derivation, e)
                    ours = False
                if ours:
                    raise InvalidPSBTError(
                        f"Output {i} pays this seed but is labelled as another wallet's.",
                        code=RejectCode.MISLABELED_OUTPUT_OWNERSHIP,
                    )


    def _reject_inconsistent_fingerprints(self, child_key_derivation_cache: dict):
        """
        Refuses a psbt where a key's derivation entry and the global xpub that derives
        that key name different master fingerprints.

        Keys are matched to xpubs by derivation, not by fingerprint, so a mislabel
        changes nothing downstream -- but it is a self-contradictory psbt, which is
        refused like the others. All-zero fingerprints are skipped on either side:
        coordinators write 00000000 for a fingerprint they do not know.
        """
        zero = bytes(4)
        for scope in list(self.psbt.inputs) + list(self.psbt.outputs):
            for public_key, derivation_path_obj in scope.bip32_derivations.items():
                if derivation_path_obj.fingerprint == zero:
                    continue
                path = derivation_path_obj.derivation
                for xpub, origin in self.psbt.xpubs.items():
                    if origin.fingerprint == zero or origin.fingerprint == derivation_path_obj.fingerprint:
                        continue
                    if len(path) < 2 or list(origin.derivation) != list(path[:-2]):
                        continue
                    try:
                        derived = PSBTParser._derive_with_cache_via_indices(xpub, path[-2:], child_key_derivation_cache)
                    except Exception:
                        continue
                    if derived.key == public_key:
                        raise InvalidPSBTError(
                            "A key's fingerprint disagrees with the xpub that derives it.",
                            code=RejectCode.INCONSISTENT_FINGERPRINTS,
                        )


    def _descriptor_owns_our_inputs(self, descriptor: Descriptor) -> bool:
        """
        Whether the descriptor derives every input this seed owns. With no BIP32 tree to
        tell ours apart (the seedless card pre-parse), every input must be the
        descriptor's. In a collaborative spend another party's inputs belong to their own
        wallet, so only ours are checked when we can tell.
        """
        num_checked = 0
        for i, inp in enumerate(self.psbt.inputs):
            if self.can_verify_derivations and not self.verified_input_derivation_paths[i]:
                # The seed does not own this input
                continue
            if not PSBTParser._descriptor_owns(descriptor, inp):
                return False
            num_checked += 1

        if num_checked == 0:
            # Can't be reached with a seed: the parse refuses a psbt it can't sign. But
            # the assurance the change check builds on is that the descriptor matched an
            # input, so never let an empty loop pass. (Upstream raises RuntimeError too.)
            raise RuntimeError("Should not have been able to reach here: the seed doesn't own any of the inputs in the PSBT")
        return True


    def _descriptor_if_it_owns_inputs(self, descriptor: Descriptor | None) -> Descriptor | None:
        """
        The descriptor, if it is a supported multisig descriptor that derives this
        seed's inputs; otherwise None, and it identifies nothing. The view refuses a
        descriptor that fails here as soon as it is loaded (VerifyMultisigWalletDescriptorView);
        this keeps one passed straight to the constructor from doing more.
        """
        if descriptor is None or not self.is_multisig:
            return None
        from seedsigner.helpers import embit_utils
        try:
            if not embit_utils.is_supported_multisig_descriptor(descriptor):
                return None
            if not self._descriptor_owns_our_inputs(descriptor):
                return None
        except Exception as e:
            logger.debug("Descriptor could not be checked against the inputs: %s", e)
            return None
        return descriptor


    def _verify_change_against_descriptor(self, descriptor: Descriptor):
        """Raises CHANGE_DESCRIPTOR_MISMATCH for the first change output it doesn't derive."""
        for change_num in range(self.num_change_outputs):
            if not self.verify_multisig_output(descriptor, change_num):
                raise InvalidPSBTError(
                    f"Descriptor does not derive change output {change_num}.",
                    code=RejectCode.CHANGE_DESCRIPTOR_MISMATCH,
                    change_num=change_num,
                )


    def verify_multisig_descriptor(self, descriptor: Descriptor):
        """
        Checks the user's multisig descriptor against this psbt and records it in
        verified_multisig_descriptor if it passes. Upstream's API, called as soon as a
        descriptor is loaded mid-flow (VerifyMultisigWalletDescriptorView).

          * The descriptor must be sortedmulti() with every key ending in /{0,1}/*.
          * It must derive the inputs this seed owns.
          * Then it must derive every change output.

        A descriptor can't be taken at face value: a compromised coordinator can hand
        the user one that lists this seed's real key next to the attacker's cosigners,
        and build the psbt's "change" from it. That descriptor derives the change, but it
        can't derive the wallet's genuine inputs -- so the inputs are checked first, and
        only a descriptor that passes them is trusted to judge the change.

        Raises InvalidPSBTError with UNSUPPORTED_MULTISIG_DESCRIPTOR,
        INPUT_DESCRIPTOR_MISMATCH or CHANGE_DESCRIPTOR_MISMATCH (carrying change_num).
        """
        from seedsigner.helpers import embit_utils
        if not embit_utils.is_supported_multisig_descriptor(descriptor):
            raise InvalidPSBTError(
                "Unsupported multisig descriptor form.",
                code=RejectCode.UNSUPPORTED_MULTISIG_DESCRIPTOR,
            )

        if not self.is_multisig:
            # We shouldn't be able to get here with a single sig psbt; just a precaution
            return

        if not self._descriptor_owns_our_inputs(descriptor):
            raise InvalidPSBTError(
                "Descriptor does not derive this seed's inputs.",
                code=RejectCode.INPUT_DESCRIPTOR_MISMATCH,
            )

        self._verify_change_against_descriptor(descriptor)
        self.verified_multisig_descriptor = descriptor


    @staticmethod
    def _descriptor_owns(descriptor: Descriptor, scope: InputScope | OutputScope) -> bool:
        """
        Whether the descriptor derives the input or output. Upstream's name; uses the
        fork's stricter rule (every entry naming a descriptor key must derive the
        script, not just the first one -- see verify_multisig_output). A derivation
        ending in a hardened address index counts as not owned.
        """
        if scope.script_pubkey is None:
            return False
        return PSBTParser._descriptor_owns_scope(descriptor, scope, scope.script_pubkey)


    def verify_multisig_output(self, descriptor: Descriptor, change_num: int) -> bool:
        """
        Whether a change output really is the known-good descriptor's.

        embit's Descriptor.owns stops at the first derivation that names one of the
        descriptor's keys. A psbt listing a genuine entry first and a decoy after it
        therefore passes, while the same entries in the other order fail. Here
        every entry that names a descriptor key has to derive this output's script,
        and has to be one of the keys that script actually contains.
        """
        return self._descriptor_owns_output(descriptor, self.get_change_data(change_num)["output_index"])


    def _descriptor_owns_output(self, descriptor: Descriptor, i: int) -> bool:
        """See verify_multisig_output; takes an output index rather than a change number."""
        return PSBTParser._descriptor_owns_scope(
            descriptor, self.psbt.outputs[i], self.psbt.tx.vout[i].script_pubkey
        )


    # Account-level paths a multisig coordinator derives by default, by script type.
    # Any hardened account number is accepted; what is "standard" is the shape.
    #   BIP-48: m/48h/coin'/account'/script', script 1h = sh(wsh), 2h = wsh
    #   BIP-45: m/45h (legacy p2sh)
    #   BIP-87: m/87h/coin'/account', any script type
    _BIP48_SCRIPT_INDEX = {"p2sh-p2wsh": 1, "p2wsh": 2}


    @staticmethod
    def is_standard_multisig_prefix(prefix: tuple, policy_type: str) -> bool:
        H = bip32.HARDENED_INDEX
        if not prefix or any(i < H for i in prefix):
            return False
        purpose = prefix[0] - H
        if purpose == 45:
            return len(prefix) == 1 and policy_type == "p2sh"
        if purpose == 87:
            return len(prefix) == 3 and prefix[1] - H in (0, 1)
        if purpose == 48:
            return (
                len(prefix) == 4
                and prefix[1] - H in (0, 1)
                and PSBTParser._BIP48_SCRIPT_INDEX.get(policy_type) == prefix[3] - H
            )
        return False


    @staticmethod
    def _multisig_prefix_family(prefix: tuple) -> tuple:
        """
        A standard prefix with its account number left out: cosigners in one family
        differ only in which account they use. Only meaningful for a prefix
        is_standard_multisig_prefix accepts.
        """
        purpose = prefix[0] - bip32.HARDENED_INDEX
        if purpose == 48:
            return (prefix[0], prefix[1], prefix[3])
        if purpose == 87:
            return (prefix[0], prefix[1])
        return tuple(prefix)


    # Values of key_path_irregularity, mildest first.
    #
    # Cosigners at different accounts of one standard scheme. Normal for a
    # managed-multisig provider, which serves many clients (or one client's
    # sub-accounts) from a single key by giving each its own account, e.g.
    # m/48h/1h/778h/2h next to the user's m/48h/1h/0h/2h (issue #477).
    KEY_PATHS__MIXED_ACCOUNTS = "mixed_accounts"
    # A path no coordinator derives by default -- the wrong purpose or script
    # index, an unhardened level, an unexpected depth -- or cosigners that don't
    # even agree on the scheme.
    KEY_PATHS__NONSTANDARD = "nonstandard"


    @property
    def has_nonstandard_key_paths(self) -> bool:
        return self.key_path_irregularity is not None


    def _check_key_origins(self):
        """
        Settle key_path_irregularity and inputs_match_descriptor.

        Either irregularity can be an honest wallet, but it is also what a psbt
        built for a lookalike wallet would show, and only the wallet's own
        descriptor tells the two apart. So the view asks for one;
        SETTING__MULTISIG_KEY_PATHS decides how insistently. Mixed accounts, an
        everyday provider layout, are never more than a warning: the user may not
        have the descriptor to hand.
        """
        self.key_path_irregularity = None
        self.inputs_match_descriptor = False
        if not self.is_multisig or not self.input_key_origins:
            return

        prefixes = {prefix for _, prefix in self.input_key_origins}
        if not all(PSBTParser.is_standard_multisig_prefix(p, self.policy["type"]) for p in prefixes):
            self.key_path_irregularity = PSBTParser.KEY_PATHS__NONSTANDARD
        elif len({PSBTParser._multisig_prefix_family(p) for p in prefixes}) > 1:
            self.key_path_irregularity = PSBTParser.KEY_PATHS__NONSTANDARD
        elif len(prefixes) > 1:
            self.key_path_irregularity = PSBTParser.KEY_PATHS__MIXED_ACCOUNTS
        # _trusted_descriptor is the descriptor only if it is a supported form and
        # derives every input this seed owns (_descriptor_if_it_owns_inputs).
        self.inputs_match_descriptor = self._trusted_descriptor is not None


    @property
    def cosigner_key_origins(self) -> list[tuple[str, str]]:
        """(fingerprint hex, account path) per cosigner, as the inputs show them."""
        return sorted(
            (hexlify(fp).decode(), bip32.path_to_str(list(prefix)))
            for fp, prefix in self.input_key_origins
        )


    @staticmethod
    def _descriptor_owns_scope(descriptor: Descriptor, scope: InputScope | OutputScope, script_pubkey) -> bool:
        """See verify_multisig_output."""
        if not scope.bip32_derivations:
            # Taproot descriptors carry their claims in the taproot map instead.
            try:
                return descriptor.owns(scope)
            except ArgumentError:
                return False

        if script_pubkey.script_type() != descriptor.scriptpubkey_type():
            return False

        matched = False
        for public_key, derivation_path_obj in scope.bip32_derivations.items():
            try:
                res = descriptor.check_derivation(derivation_path_obj)
            except ArgumentError:
                # Names a descriptor key but ends in a hardened address index, which a
                # ranged key can't derive.
                return False
            if res is None:
                continue
            idx, branch_idx = res
            try:
                derived = descriptor.derive(idx, branch_index=branch_idx)
            except ArgumentError:
                # A hardened address index: a ranged key only derives non-hardened
                # children, so the descriptor doesn't own this.
                return False
            if derived.script_pubkey().data != script_pubkey.data:
                return False
            committed = derived.witness_script() or derived.redeem_script()
            if committed is not None:
                if committed.script_type() == "p2wpkh":
                    # sh(wpkh): the script holds the key's hash, not the key.
                    if script.p2wpkh(public_key).data != committed.data:
                        return False
                elif public_key.sec() not in committed.data:
                    return False
            matched = True
        return matched


    def _fill_missing_fingerprints(self, child_key_derivation_cache: dict):
        """
        Fix for when fingerprint is missing (defaults to all zeros). Happens when the user
        creates a new wallet in an external coordinator but only provides the xpub
        (fingerprint and derivation path are omitted).

        Filling the missing fingerprints allows SeedSigner to correctly identify inputs /
        outputs that belong to the signing seed.

        see: https://github.com/SeedSigner/seedsigner/issues/359
        """
        if not self.root:
            return 0

        if not isinstance(self.root, bip32.HDKey):
            # WIF/BIP38 signing uses a bare private key; there are no BIP32
            # derivations to reconcile.
            return 0

        def _fill_scope(scope: InputScope | OutputScope):
            """Helper function to fill missing fingerprints in a scope (input/output)"""

            # Helper function to check and fix fingerprint
            def _get_updated_fingerprint(public_key: PublicKey, derivation_path_obj: DerivationPath, is_taproot: bool) -> DerivationPath | None:
                if derivation_path_obj.fingerprint != b"\x00\x00\x00\x00":
                    return None

                # If the signing seed really derives the psbt-provided public key at the
                # claimed derivation path, this input/output is owned by the signing seed.
                # In that case we populate the missing (zero) fingerprint with the signing
                # seed's master fingerprint so downstream parsing/signing can treat it as
                # owned by this seed.
                # root_path / master_fingerprint keep this correct when `root` is an
                # account-level xpub from a smartcard rather than the master key.
                if PSBTParser.seed_owns_pubkey(self.root, derivation_path_obj.derivation, public_key, child_key_derivation_cache, is_taproot=is_taproot, root_path=self.root_path):
                    return DerivationPath(self.master_fingerprint or self.root.my_fingerprint, derivation_path_obj.derivation)
                return None

            # Handle regular BIP32 derivations
            for public_key, derivation_path_obj in list(scope.bip32_derivations.items()):
                new_derivation = _get_updated_fingerprint(public_key, derivation_path_obj, is_taproot=False)
                if new_derivation:
                    scope.bip32_derivations[public_key] = new_derivation
                    logger.debug(f"Filled missing fingerprint for pubkey {public_key.sec().hex()} derivation {bip32.path_to_str(derivation_path_obj.derivation)}")

            # Handle Taproot derivations
            for public_key, (leaf_hashes, derivation_path_obj) in list(scope.taproot_bip32_derivations.items()):
                new_derivation = _get_updated_fingerprint(public_key, derivation_path_obj, is_taproot=True)
                if new_derivation:
                    scope.taproot_bip32_derivations[public_key] = (leaf_hashes, new_derivation)
                    logger.debug(f"Filled missing fingerprint for pubkey {public_key.sec().hex()} derivation {bip32.path_to_str(derivation_path_obj.derivation)}")

        for inp in self.psbt.inputs:
            _fill_scope(inp)

        for out in self.psbt.outputs:
            _fill_scope(out)


    def get_total_output_value(self, include_change: bool = False):
        """
            Returns the sum of all outputs (fee not included).

            `change_data` holds every output that comes back to this seed, which is two
            different things: change, and self-transfers to one of our own receive
            addresses. With `include_change=False` only the change is subtracted;
            self-transfers stay in the total, since the user chose to send funds there
            just as they did for any external recipient. The two are told apart the way
            the views do it, by `is_change_branch` on the derivation path the parse
            proved this seed owns.

            Used to decide whether the fee is high relative to what is actually being
            sent, and whether to warn.
        """
        total = sum(out.value for out in self.psbt.tx.vout)

        if include_change:
            return total

        # Subtract the change; keep self-transfers, they count as recipients.
        true_change = sum(
            entry["amount"]
            for entry in self.change_data
            if PSBTParser.is_change_branch(entry["verified_derivation_path"])
        )
        return total - true_change


    def has_high_fee(self):
        """
        Whether the fee is more than HIGH_FEES_WARNING_THRESHOLD percent of what is being
        sent: every output except change. When the change is all there is (a sweep or
        consolidation into the change branch), what is being sent is the change itself,
        so the fee is measured against that rather than never counting as high. With no
        output value at all, any fee is the whole spend.
        """
        sent = self.get_total_output_value()
        if sent <= 0:
            sent = self.get_total_output_value(include_change=True)
        if sent <= 0:
            return self.fee_amount > 0
        return self.fee_amount > (self.HIGH_FEES_WARNING_THRESHOLD / 100) * sent
