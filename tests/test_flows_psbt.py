from binascii import a2b_base64
from unittest.mock import Mock
from copy import deepcopy
import json

from embit import bip32, script
from embit.psbt import PSBT, DerivationPath

import pytest

from base import BaseTest, FlowTest, FlowStep
from psbt_testing_util import (NUMS_INTERNAL_KEY, PSBTTestData, claim_seed_owns_key,
    create_op_return_output, create_op_return_psbt, create_output, foreign_public_key,
    p2tr_with_script_tree, repoint_at_a_different_quorum, repoint_change, root_for_seed,
    set_input_locking_script, tapleaf_hash)

from seedsigner.controller import Controller
from seedsigner.gui.screens.screen import RET_CODE__BACK_BUTTON
from seedsigner.views.view import MainMenuView, View
from seedsigner.views import scan_views, seed_views, psbt_views
from seedsigner.models.psbt_parser import OPCODES, PSBTParser
from seedsigner.models.seed import Seed
from seedsigner.models.settings import SettingsConstants


class TestPSBTFlows(FlowTest):

    def test_scan_psbt_first_then_correct_seedqr_flow(self):
        """
            Selecting "Scan" from the MainMenuView and scanning a PSBT should enter the PSBTSelectSeedView flow
            when Scan a Seed is selected from PSBTSelectSeedView it should enter the ScanView flow
            when a SeedQR is scanned it should enter the PSBTOverviewView flow
            since the PSBT has change no warning is displayed and it should enter the PSBTMathView flow
            since the PSBT is not a self transfer it should enter the PSBTAddressDetailsView flow
        """
        def load_psbt_into_decoder(view: scan_views.ScanView):
            """
                PSBT Tx and Wallet Details
                - Single Sig Wallet P2WPKH (Native Segwit) with no passphrase
                - Regtest c751dc07 m/84'/1'/0' tpubDDZBrnxMxbVzqt8EoEiABPxeKzFWma5pra5UEbg3Wst1hrwr6feuvcy7Sov7cpuYx94ypuy1PQ9NDNoQagFs37wGALzLb5Ei3FvyJWPPPKZ
                - 2 Inputs
                    - 56,522,834 sats
                    - 1,990,245,069 sats
                - 4 Outputs
                    - 1 Output to another wallet (bcrt1q7cw0wzy8g6mq5qvkpvhnk5gsps5ncy3srp0n2j) of 123,456 sats
                    - 3 Outputs change
                        - 3 outputs to emulate a fake mix to increase privacy
                        - Change addresses are index 1/7, 1/8, 1/9
                        - 1/7 address bcrt1q53j0xwuskuf5gnvynadh0hlazyy8srydlucrhg with amount 123,456 sats
                        - 1/8 address bcrt1q5gtw3zfp4cx67yk5q42q6j6rfza8aqcwpyyslv with amount 1,990,121,477 sats
                        - 1/9 address bcrt1q9rrg7399m43cn0yg4tz0v0ate89jgf2d6kpz7v with amount 56,399,242 sats
                    - Fee 272 sats
            """
            view.decoder.add_data("cHNidP8BANgCAAAAAsTXZs3fz/dmGb6M80+jjvJZdYya+cw5bT/dGuhZFdSlAAAAAAD9////qo6xg/UZAvUkcbse1F+C9zbP/FeZNjThx7SCIn6eMCgBAAAAAP3///8EQOIBAAAAAAAWABSkZPM7kLcTRE2En1t33/0RCHgMjQXYnnYAAAAAFgAUKMaPRKXdY4m8iKrE9j+rycskJU1A4gEAAAAAABYAFPYc9wiHRrYKAZYLLztREAwpPBIwipVcAwAAAAAWABSiFuiJIa4NrxLUBVQNS0NIun6DDtoRAABPAQQ1h88DBcQGZIAAAAA+0J+jlNL3dpWwlnBi8Dx+Ipg4e6uvB3HdjzFPX7r9CAOOlAIxgII+/xCcj+XoEenKH7wj5s5wlu7Q7CCZWFLGLhA5Su0UVAAAgAEAAIAAAACAAAEA7QIAAAAEE6njX/fnvn7hbkKIRcxzNYFOSfbCdNeWnd7Fe/1UcQ0BAAAAAP3///8TqeNf9+e+fuFuQohFzHM1gU5J9sJ015ad3sV7/VRxDQMAAAAA/f///xOp41/3575+4W5CiEXMczWBTkn2wnTXlp3exXv9VHENBAAAAAD9////E6njX/fnvn7hbkKIRcxzNYFOSfbCdNeWnd7Fe/1UcQ0GAAAAAP3///8CUnheAwAAAAAWABRCfygPJ+Fjsx4BknYvvm3A3qKn2xJ/XQcAAAAAF6kU1I4TAst5nAj15ey7vwe5cM3OFq+HlhEAAAEBH1J4XgMAAAAAFgAUQn8oDyfhY7MeAZJ2L75twN6ip9sBAwQBAAAAIgYCo7sfm78RQY3B5n0ac/QF8VtMAzFnci+h5D1MtpgRY7oYOUrtFFQAAIABAACAAAAAgAEAAAAGAAAAAAEAcQIAAAABxY7wh0nsfJQfzWrD/9rN9BYsM+iOmPaO6I0ANFgO/PcAAAAAAP3///8CptiUAAAAAAAWABRIm4HhQY/TzOjeWSPRrbuJo9MlW826oHYAAAAAFgAU0z+0L2QSLGtyQTn8FhbCpcI7jbliAQAAAQEfzbqgdgAAAAAWABTTP7QvZBIsa3JBOfwWFsKlwjuNuQEDBAEAAAAiBgITHmebEANk81CraV4xZIpqkNjjw0tIvezl1Ism1NRH3Rg5Su0UVAAAgAEAAIAAAACAAQAAAAAAAAAAIgICuTT7WnuiUTpObjWnZFHzIeEvW9PTB+1LLVFNQJVFeIIYOUrtFFQAAIABAACAAAAAgAEAAAAHAAAAACICAk8f3hpc5C35chgSg+Pe2zZ9IhHREd4aKW2+yAMRIFeqGDlK7RRUAACAAQAAgAAAAIABAAAACQAAAAAAIgIDjt1CjvrnMMnjbmTNKUAYoKEDRbmKjNjbq+6Ppqj3bqQYOUrtFFQAAIABAACAAAAAgAEAAAAIAAAAAA==")

        def load_seed_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data("080115060387063104071857067618681125136207731354")
    
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),  # simulate read PSBT; ret val is ignored
            FlowStep(psbt_views.PSBTSelectSeedView, button_data_selection=psbt_views.PSBTSelectSeedView.SCAN_SEED),
            FlowStep(scan_views.ScanSeedQRView, before_run=load_seed_into_decoder),
            FlowStep(seed_views.SeedFinalizeView, button_data_selection=seed_views.SeedFinalizeView.FINALIZE),
            FlowStep(seed_views.SeedOptionsView, is_redirect=True),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTAddressDetailsView, button_data_selection=0),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.NEXT),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.NEXT),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.NEXT),
            FlowStep(psbt_views.PSBTFinalizeView, button_data_selection=psbt_views.PSBTFinalizeView.APPROVE_PSBT),
            FlowStep(psbt_views.PSBTSignedQRDisplayView),
            FlowStep(MainMenuView)
        ])

        # Run the same PSBT flow again, this time selecting the seed that the
        # previous flow left loaded in memory.
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
        ])

        # Selecting the existing seed should have set it as the signing seed
        assert self.controller.psbt_seed is self.controller.storage.seeds[0]


    def test_tampered_input_amounts_routes_to_input_verification_failed(self):
        """
            A psbt whose non_witness_utxo doesn't verify can declare any input amounts it
            likes, which means it can display any fee it likes. It should be discarded
            outright with no option to proceed.
        """
        def load_tampered_psbt_into_decoder(view: scan_views.ScanView):
            # Editing the non_witness_utxo changes the txid it hashes to, so it no longer
            # matches the txid the input claims to spend.
            psbt = PSBT.parse(a2b_base64(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_2_INPUTS))
            psbt.inputs[0].non_witness_utxo.vout[0].value += 100_000
            view.decoder.add_data(str(psbt))

        def load_seed_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data("080115060387063104071857067618681125136207731354")

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_tampered_psbt_into_decoder),
            FlowStep(psbt_views.PSBTSelectSeedView, button_data_selection=psbt_views.PSBTSelectSeedView.SCAN_SEED),
            FlowStep(scan_views.ScanSeedQRView, before_run=load_seed_into_decoder),
            FlowStep(seed_views.SeedFinalizeView, button_data_selection=seed_views.SeedFinalizeView.FINALIZE),
            FlowStep(seed_views.SeedOptionsView, is_redirect=True),

            # Parsing fails, so the overview never renders; it redirects straight to the warning
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTInputAmountVerificationFailedView),
            FlowStep(MainMenuView),
        ])


    def test_scan_psbt_first_then_load_electrum_seed(self):
        """
            Should be able to load an Electrum mnemonic after first loading in a psbt.
        """
        def load_psbt_into_decoder(view: scan_views.ScanView):
            # Single sig psbt for the below Electrum mnemonic
            view.decoder.add_data("cHNidP8BAHECAAAAAX9/d6VyI7nvVTyhLBfqu05za2AJ2Z0dKMC0cUX+S2U7AQAAAAD9////AgeHAAAAAAAAFgAUOnNPuZMD1sQudt3+7LvHBUvGhyd//gAAAAAAABYAFGO9QLvu4V9/hz6ZjbIGMrqsEiIYAjQTAAABAR+ghgEAAAAAABYAFKawrgcT62jmIVQwyHPCV0thmJWbAQDBAQAAAAABAYeHL9UQlz/jEKUuNNY3LTeQRjudjBinsP2L0ppvgRt0AAAAAAD/////AnbP3rsPAAAAIlEgtgmCioGjfKwp6f8rOoI4OPb+ZV8db581J9IizZPskl2ghgEAAAAAABYAFKawrgcT62jmIVQwyHPCV0thmJWbAUDCBlMh9VjZN2NdU9Wabi0o3Ct1q9YHTsJRLAkLfUuIHB+BE+ucR4bdGAJG5nBhCWOmCXbpRwKP1INRYvkuQ2fHAAAAACIGA2+PEYHyVy6nhYwAx5SJKBIWXjsWgjhhf/2FEWqXgxnoEKNOC3gAAACAAAAAAAAAAAAAACICA0SBeeHxfHdny6rUnQJuteAnQ7shSydexjJCkSJarn3mEKNOC3gAAACAAQAAAAEAAAAA")

        self.settings.set_value(SettingsConstants.SETTING__ELECTRUM_SEEDS, SettingsConstants.OPTION__ENABLED)

        sequence = [
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),  # simulate read PSBT; ret val is ignored
            FlowStep(psbt_views.PSBTSelectSeedView, button_data_selection=psbt_views.PSBTSelectSeedView.TYPE_ELECTRUM),
            FlowStep(seed_views.SeedElectrumMnemonicStartView),
        ]

        # Load the associated Electrum mnemonic during the flow
        for word in "apple drip silly junior language resource unaware whale snake copy gravity tank".split():
            sequence += [
                FlowStep(seed_views.SeedMnemonicEntryView, screen_return_value=word),
            ]

        sequence += [
            FlowStep(seed_views.SeedFinalizeView, button_data_selection=seed_views.SeedFinalizeView.FINALIZE),
            FlowStep(seed_views.SeedOptionsView, is_redirect=True),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTMathView),
        ]

        self.run_sequence(sequence)


    def test_scan_multisig_psbt_seed_already_signed_flow(self):
        
        def load_psbt_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data("cHNidP8BAIkCAAAAAc9dCSh2RcRPfHaT5bNVBpbg0jAekRLqOK+bpN/QA0jeAAAAAAD9////AtAHAAAAAAAAIlEg24shYsV3IRCzlgmMKjAsR4Ad9tX896z7zDAi5q0TU9H3CgAAAAAAACIAIByGQg/VP2aRID62ty40E64HYZeRRsKRGLt8J/76R6stQ04FAE8BBDWHzwSLLGdzgAAAAq3q6nR20JnHR+vKrBQdWxN9C7xU8zNX942mVF7AQpl2ArrdLwVlkGxaatQJ4wwkvypNBKbwOq9hXGLNlKi7rZWAFDUxzXUwAACAAQAAgAAAAIACAACATwEENYfPBHOCZmWAAAACmH6KTXIny0vueRgQFBq4M6oMuG8f1QM0I/RzKQ03bCgCHrF0fyUtV0+FD2N34u/woqb8MAt/o+7Ed58RddhY8zYUCUjSaDAAAIABAACAAAAAgAIAAIAAAQEriBMAAAAAAAAiACBY4WsjDgJXLj3VW222jU1tkIIhT26ce/2efH73BWGGBiICAqyfkrdUO662QBrdvJcSOZMFxniD7M1awm9U0Kb5XCm5RzBEAiAPkQTY84YjFFkpD6MI2cc5rJySqws5fsTQA/8XEZFpbAIgTNVykbEH4Z7bqyzhhy6lty0K8rtCUDCaHNv+47NNIWgBAQMEAQAAAAEFR1IhApL4XO+VE1pPYn5wnRFyJQKVSc9TX2dO6KIBH6jwvgPaIQKsn5K3VDuutkAa3byXEjmTBcZ4g+zNWsJvVNCm+VwpuVKuIgYCkvhc75UTWk9ifnCdEXIlApVJz1NfZ07oogEfqPC+A9ocNTHNdTAAAIABAACAAAAAgAIAAIAAAAAAAAAAACIGAqyfkrdUO662QBrdvJcSOZMFxniD7M1awm9U0Kb5XCm5HAlI0mgwAACAAQAAgAAAAIACAACAAAAAAAAAAAAAAAEBR1IhApYXaczuYbBM/A+EH639Ir2yIB4PxL46dK/I1V1O9aHgIQLa02HCI/+EP+9gGpxHskjYWFN5hZzXY7RRvwV4UF42ylKuIgIClhdpzO5hsEz8D4Qfrf0ivbIgHg/Evjp0r8jVXU71oeAcNTHNdTAAAIABAACAAAAAgAIAAIABAAAAAAAAACICAtrTYcIj/4Q/72AanEeySNhYU3mFnNdjtFG/BXhQXjbKHAlI0mgwAACAAQAAgAAAAIACAACAAQAAAAAAAAAA")
        
        def load_seed_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data("073318950739065415961602009907670428187212261116")
            
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),  # simulate read PSBT; ret val is ignored
            FlowStep(psbt_views.PSBTSelectSeedView, button_data_selection=psbt_views.PSBTSelectSeedView.SCAN_SEED),
            FlowStep(scan_views.ScanSeedQRView, before_run=load_seed_into_decoder),
            FlowStep(seed_views.SeedFinalizeView, button_data_selection=seed_views.SeedFinalizeView.FINALIZE),
            FlowStep(seed_views.SeedOptionsView, is_redirect=True),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTAddressDetailsView, button_data_selection=0),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.SKIP_VERIFICATION),
            FlowStep(psbt_views.PSBTFinalizeView, button_data_selection=psbt_views.PSBTFinalizeView.APPROVE_PSBT),
            FlowStep(psbt_views.PSBTSigningErrorView, button_data_selection=psbt_views.PSBTSigningErrorView.SELECT_DIFF_SEED),
            FlowStep(psbt_views.PSBTSelectSeedView, button_data_selection=psbt_views.PSBTSelectSeedView.SCAN_SEED),
            FlowStep(scan_views.ScanSeedQRView, before_run=load_seed_into_decoder),
            FlowStep(seed_views.SeedFinalizeView, button_data_selection=seed_views.SeedFinalizeView.TYPE_PASSPHRASE),
            FlowStep(seed_views.SeedAddPassphraseView, screen_return_value=dict(passphrase="abc")),
            FlowStep(seed_views.SeedReviewPassphraseView, button_data_selection=seed_views.SeedReviewPassphraseView.DONE),
            FlowStep(seed_views.SeedOptionsView, is_redirect=True),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTAddressDetailsView, button_data_selection=0),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.SKIP_VERIFICATION),
            FlowStep(psbt_views.PSBTFinalizeView, button_data_selection=psbt_views.PSBTFinalizeView.APPROVE_PSBT),
            FlowStep(psbt_views.PSBTSignedQRDisplayView),
            FlowStep(MainMenuView),
        ])


    def test_parse_and_display_op_return_content(self):
        """
            PSBTs that include an OP_RETURN should be able to be parsed like any other
            PSBT and route to the dedicated OP_RETURN View to display the content
        """
        def load_psbt_into_decoder(view: scan_views.ScanView):
            """
                PSBT Tx and Wallet Details
                - Single Sig Wallet P2WPKH (Native Segwit) with no passphrase
                - Regtest 0fb882ff m/84'/1'/0' tpubDCfk37PqcQx6nFtFVuYHvRLJHxvYj33NjHkKRyRmWyCjyJ64sYBXyVjsTHaLBp5GLhM91VBgJ8nKDWDu52J2xVRy64c7ybEjjyWQJuQGLcg
                - 1 Input
                    - 99,992,460 sats
                - 2 Outputs
                    - 1 Output back to self (bcrt1qvwkhakqhz7m7kmz6332avatsmdy32m644g86vv) of 99,992,296 sats
                    - 1 OP_RETURN: "Chancellor on the brink of third bailout"
                - Fee 164 sats
            """
            view.decoder.add_data("cHNidP8BAIYCAAAAATpQ10o+gKdZ8ThpKsbfHiHYn3NhvUrQ5DvW0ZWX8jKLAAAAAAD9////AujC9QUAAAAAFgAUY61+2BcXt+tsWoxV1nVw20kVb1UAAAAAAAAAACtqTChDaGFuY2VsbG9yIG9uIHRoZSBicmluayBvZiB0aGlyZCBiYWlsb3V0aQAAAE8BBDWHzwNXmUmVgAAAANRFa7R5gYD84Wbha3d1QnjgfYPOBw87on6cXS32WoyqAsPFtPxB7PRTdbujUnBPUVDh9YUBtwrl4nc0OcRNGvIyEA+4gv9UAACAAQAAgAAAAIAAAQB0AgAAAAGNFK/1X0fP5q+nu5XX7Tk2VRa0EL+jkGI9CHiJvsjZCgAAAAAA/f///wKMw/UFAAAAABYAFIpZMNnUU6cQt8Q0YpZ0pnvsSA5fAAAAAAAAAAAZakwWYml0Y29pbiBpcyBmcmVlIHNwZWVjaGgAAAABAR+Mw/UFAAAAABYAFIpZMNnUU6cQt8Q0YpZ0pnvsSA5fAQMEAQAAACIGAvxDI0eNI1oQ2AU69R7A0jf+hUdilWCgrWHgdzkqlaXMGA+4gv9UAACAAQAAgAAAAIAAAAAAAQAAAAAiAgK9qKtzGWyiRrpmupdA99NVLriz3GQy6cENbyD19sfl/hgPuIL/VAAAgAEAAIAAAACAAAAAAAIAAAAAAA==")

        def load_seed_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data("114006021552133507590698063102151531110102551496")

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),  # simulate read PSBT; ret val is ignored
            FlowStep(psbt_views.PSBTSelectSeedView, button_data_selection=psbt_views.PSBTSelectSeedView.SCAN_SEED),
            FlowStep(scan_views.ScanSeedQRView, before_run=load_seed_into_decoder),
            FlowStep(seed_views.SeedFinalizeView, button_data_selection=seed_views.SeedFinalizeView.FINALIZE),
            FlowStep(seed_views.SeedOptionsView, is_redirect=True),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.NEXT),

            # Should route to display OP_RETURN content
            FlowStep(psbt_views.PSBTOpReturnView, button_data_selection=0),

            # Should be able to sign the psbt
            FlowStep(psbt_views.PSBTFinalizeView, button_data_selection=psbt_views.PSBTFinalizeView.APPROVE_PSBT),
            FlowStep(psbt_views.PSBTSignedQRDisplayView),
            FlowStep(MainMenuView)
        ])


    def test_scan_psbt_then_scan_wif_flow(self):
        from embit import ec, script, psbt
        from embit.transaction import Transaction, TransactionInput, TransactionOutput
        import os, base64

        # Enable WIF signing for this test
        self.settings.set_value(SettingsConstants.SETTING__WIF_KEYS, SettingsConstants.OPTION__ENABLED)

        priv = ec.PrivateKey(os.urandom(32))
        wif = priv.wif()
        pub = priv.get_public_key()
        spk = script.p2wpkh(pub)
        tx = Transaction(1, [TransactionInput(b"\x00" * 32, 0)], [TransactionOutput(900, spk)], 0)
        p = psbt.PSBT(tx)
        p.inputs[0].witness_utxo = TransactionOutput(1000, spk)
        psbt_b64 = base64.b64encode(p.serialize()).decode()

        def load_psbt_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data(psbt_b64)

        def load_wif_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data(wif)

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),
            FlowStep(psbt_views.PSBTSelectSeedView, button_data_selection=psbt_views.PSBTSelectSeedView.SCAN_WIF),
            FlowStep(scan_views.ScanWIFQRView, before_run=load_wif_into_decoder),
            FlowStep(psbt_views.PSBTOverviewView),
        ])

    def test_scan_psbt_then_scan_bip38_flow(self):
        from embit import ec, script, psbt
        from embit.transaction import Transaction, TransactionInput, TransactionOutput
        import base64
        from seedsigner.models.bip38 import BIP38Key

        # Enable BIP38 signing for this test
        self.settings.set_value(SettingsConstants.SETTING__BIP38_KEYS, SettingsConstants.OPTION__ENABLED)

        enc = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg"
        passphrase = "TestingOneTwoThree"
        priv = BIP38Key(enc).decrypt(passphrase).privkey
        pub = priv.get_public_key()
        spk = script.p2wpkh(pub)
        tx = Transaction(1, [TransactionInput(b"\x00" * 32, 0)], [TransactionOutput(900, spk)], 0)
        p = psbt.PSBT(tx)
        p.inputs[0].witness_utxo = TransactionOutput(1000, spk)
        psbt_b64 = base64.b64encode(p.serialize()).decode()

        def load_psbt_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data(psbt_b64)

        def load_bip38_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data(enc)

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),
            FlowStep(psbt_views.PSBTSelectSeedView, button_data_selection=psbt_views.PSBTSelectSeedView.SCAN_BIP38),
            FlowStep(scan_views.ScanBIP38QRView, before_run=load_bip38_into_decoder),
            FlowStep(psbt_views.PSBTBIP38PassphraseView, screen_return_value=dict(passphrase=passphrase)),
            FlowStep(psbt_views.PSBTOverviewView),
        ])


class TestPSBTSatochip(FlowTest):

    def test_satochip_connect_failure_returns_to_select_menu(self, monkeypatch):
        """Satochip connection failure should return to the signer selection menu."""
        from seedsigner.views import scan_views, psbt_views
        from seedsigner.views.view import MainMenuView
        from seedsigner.helpers import seedkeeper_utils

        def load_psbt_into_decoder(view: scan_views.ScanView):
            # Single sig PSBT for tests
            view.decoder.add_data(
                "cHNidP8BAHECAAAAAX9/d6VyI7nvVTyhLBfqu05za2AJ2Z0dKMC0cUX+S2U7AQAAAAD9////AgeHAAAAAAAAFgAUOnNPuZMD1sQudt3+7LvHBUvGhyd//gAAAAAAABYAFGO9QLvu4V9/hz6ZjbIGMrqsEiIYAjQTAAABAR+ghgEAAAAAABYAFKawrgcT62jmIVQwyHPCV0thmJWbAQDBAQAAAAABAYeHL9UQlz/jEKUuNNY3LTeQRjudjBinsP2L0ppvgRt0AAAAAAD/////AnbP3rsPAAAAIlEgtgmCioGjfKwp6f8rOoI4OPb+ZV8db581J9IizZPskl2ghgEAAAAAABYAFKawrgcT62jmIVQwyHPCV0thmJWbAUDCBlMh9VjZN2NdU9Wabi0o3Ct1q9YHTsJRLAkLfUuIHB+BE+ucR4bdGAJG5nBhCWOmCXbpRwKP1INRYvkuQ2fHAAAAACIGA2+PEYHyVy6nhYwAx5SJKBIWXjsWgjhhf/2FEWqXgxnoEKNOC3gAAACAAAAAAAAAAAAAACICA0SBeeHxfHdny6rUnQJuteAnQ7shSydexjJCkSJarn3mEKNOC3gAAACAAQAAAAEAAAAA"
            )

        def mock_init_satochip(parent, init_card_filter=None, require_pin=True, backend_preference=None):
            return None

        monkeypatch.setattr(seedkeeper_utils, "init_satochip", mock_init_satochip)

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),
            FlowStep(psbt_views.PSBTSelectSeedView, button_data_selection=psbt_views.PSBTSelectSeedView.SATOCHIP),
            FlowStep(psbt_views.PSBTSelectSeedView),
        ])

    def test_satochip_fingerprint_mismatch_shows_warning(self, monkeypatch):
        """Mismatch between card fingerprint and PSBT should warn and return to selection."""
        from embit.bip32 import HDKey
        from embit import networks
        from seedsigner.views import scan_views, psbt_views
        from seedsigner.views.view import MainMenuView
        from seedsigner.helpers import seedkeeper_utils

        def load_psbt_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data(
                "cHNidP8BAHECAAAAAX9/d6VyI7nvVTyhLBfqu05za2AJ2Z0dKMC0cUX+S2U7AQAAAAD9////AgeHAAAAAAAAFgAUOnNPuZMD1sQudt3+7LvHBUvGhyd//gAAAAAAABYAFGO9QLvu4V9/hz6ZjbIGMrqsEiIYAjQTAAABAR+ghgEAAAAAABYAFKawrgcT62jmIVQwyHPCV0thmJWbAQDBAQAAAAABAYeHL9UQlz/jEKUuNNY3LTeQRjudjBinsP2L0ppvgRt0AAAAAAD/////AnbP3rsPAAAAIlEgtgmCioGjfKwp6f8rOoI4OPb+ZV8db581J9IizZPskl2ghgEAAAAAABYAFKawrgcT62jmIVQwyHPCV0thmJWbAUDCBlMh9VjZN2NdU9Wabi0o3Ct1q9YHTsJRLAkLfUuIHB+BE+ucR4bdGAJG5nBhCWOmCXbpRwKP1INRYvkuQ2fHAAAAACIGA2+PEYHyVy6nhYwAx5SJKBIWXjsWgjhhf/2FEWqXgxnoEKNOC3gAAACAAAAAAAAAAAAAACICA0SBeeHxfHdny6rUnQJuteAnQ7shSydexjJCkSJarn3mEKNOC3gAAACAAQAAAAEAAAAA"
            )

        seed = b"\x01" * 32
        root = HDKey.from_seed(seed, version=networks.NETWORKS["main"]["xprv"])
        master_xpub = root.to_public().to_base58()
        account_xpub = root.derive("m/84h/0h/0h").to_public().to_base58()

        class MockConnector:
            def card_bip32_get_xpub(self, path, xtype, is_mainnet):
                if path == "":
                    return master_xpub
                if path == "m/84'/0'/0'":
                    return account_xpub
                raise ValueError("unexpected path")

        monkeypatch.setattr(seedkeeper_utils, "init_satochip", lambda *args, **kwargs: MockConnector())

        controller = Controller.get_instance()
        controller.storage.seeds = []
        controller.psbt_parser = None
        controller.psbt_sign_with_satochip = False
        controller.Satochip_Connector = None

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTSelectSeedView),
        ])

        assert controller.psbt_parser is None
        assert controller.psbt_sign_with_satochip is False

    def test_satochip_2fa_enabled_blocks_signing(self, monkeypatch):
        """A card with 2FA enabled should warn and return to selection without signing."""
        from seedsigner.helpers import seedkeeper_utils

        def load_psbt_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data(
                "cHNidP8BAHECAAAAAX9/d6VyI7nvVTyhLBfqu05za2AJ2Z0dKMC0cUX+S2U7AQAAAAD9////AgeHAAAAAAAAFgAUOnNPuZMD1sQudt3+7LvHBUvGhyd//gAAAAAAABYAFGO9QLvu4V9/hz6ZjbIGMrqsEiIYAjQTAAABAR+ghgEAAAAAABYAFKawrgcT62jmIVQwyHPCV0thmJWbAQDBAQAAAAABAYeHL9UQlz/jEKUuNNY3LTeQRjudjBinsP2L0ppvgRt0AAAAAAD/////AnbP3rsPAAAAIlEgtgmCioGjfKwp6f8rOoI4OPb+ZV8db581J9IizZPskl2ghgEAAAAAABYAFKawrgcT62jmIVQwyHPCV0thmJWbAUDCBlMh9VjZN2NdU9Wabi0o3Ct1q9YHTsJRLAkLfUuIHB+BE+ucR4bdGAJG5nBhCWOmCXbpRwKP1INRYvkuQ2fHAAAAACIGA2+PEYHyVy6nhYwAx5SJKBIWXjsWgjhhf/2FEWqXgxnoEKNOC3gAAACAAAAAAAAAAAAAACICA0SBeeHxfHdny6rUnQJuteAnQ7shSydexjJCkSJarn3mEKNOC3gAAACAAQAAAAEAAAAA"
            )

        class MockConnector:
            needs_2FA = True

        monkeypatch.setattr(seedkeeper_utils, "init_satochip", lambda *args, **kwargs: MockConnector())

        controller = Controller.get_instance()
        controller.storage.seeds = []
        controller.psbt_parser = None
        controller.psbt_sign_with_satochip = False
        controller.Satochip_Connector = None

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),
            # No seeds loaded -> index 0 is the SATOCHIP option. screen_return_value (not
            # button_data_selection) because the View shows a second, non-button Screen
            # (the 2FA warning) during this step.
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTSelectSeedView),
        ])

        assert controller.psbt_parser is None
        assert controller.psbt_sign_with_satochip is False

    def test_multisig_card_parser_uses_configured_network(self, monkeypatch):
        """
        A multisig PSBT signed with a smartcard (Satochip or Keycard) must be parsed
        with the configured network rather than the parser's mainnet default. On a
        non-mainnet network the wrong HRP silently rewrites every address shown on
        screen (e.g. tb1q... -> bc1q...), so the parser's network and the rendered
        destination address are both asserted here.
        """
        import base64

        from seedsigner.views import scan_views, psbt_views
        from seedsigner.views.view import MainMenuView
        from seedsigner.helpers import seedkeeper_utils

        psbt = PSBT.parse(a2b_base64(PSBTTestData.MULTISIG_NATIVE_SEGWIT_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.MULTISIG_NATIVE_SEGWIT_RECEIVE))
        psbt_b64 = base64.b64encode(psbt.serialize()).decode()

        def load_psbt_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data(psbt_b64)

        class MockCard:
            needs_2FA = False

        monkeypatch.setattr(seedkeeper_utils, "init_satochip", lambda *args, **kwargs: MockCard())

        controller = Controller.get_instance()
        controller.storage.seeds = []
        controller.psbt_parser = None
        controller.psbt_sign_with_satochip = False

        # Network on testnet -> addresses must render as tb1...
        self.settings.set_value(SettingsConstants.SETTING__NETWORK, SettingsConstants.TESTNET)
        self.settings.set_value(
            SettingsConstants.SETTING__SATOCHIP_SUPPORT,
            SettingsConstants.OPTION__ENABLED,
        )

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),
            FlowStep(psbt_views.PSBTSelectSeedView, button_data_selection=psbt_views.PSBTSelectSeedView.SATOCHIP),
        ])

        parser = controller.psbt_parser
        assert parser is not None
        assert parser.network == SettingsConstants.TESTNET
        assert parser.is_multisig
        assert parser.destination_addresses and parser.destination_addresses[0].startswith("tb1")


class TestCardMultisigChange(BaseTest):
    """
    The Satochip/Keycard multisig flow parses with no seed, so only a loaded
    descriptor can identify change -- and loading one must re-read the psbt.
    """

    def setup_method(self):
        super().setup_method()
        from psbt_suite_util import load_psbt
        self.controller.psbt = load_psbt("TX-21.ms_honest_change_no_xpubs")
        self.controller.psbt_seed = None
        self.controller.psbt_sign_with_satochip = True
        self.settings.set_value(SettingsConstants.SETTING__NETWORK, SettingsConstants.MAINNET)

    def test_change_is_unidentified_without_a_descriptor(self):
        parser = psbt_views.seedless_multisig_parser(self.controller, self.settings)
        assert parser.num_change_outputs == 0
        assert parser.unidentified_change_outputs == [0]

    def test_overview_re_reads_the_psbt_with_the_loaded_descriptor(self):
        """MultisigWalletDescriptorView drops the parser; the overview must rebuild it seedless."""
        from embit.descriptor import Descriptor
        from psbt_suite_util import MULTISIG_DESCRIPTOR

        self.controller.multisig_wallet_descriptor = Descriptor.from_string(MULTISIG_DESCRIPTOR)
        self.controller.psbt_parser = None

        psbt_views.PSBTOverviewView()

        parser = self.controller.psbt_parser
        assert parser is not None
        assert parser.num_change_outputs == 1
        assert parser.unidentified_change_outputs == []



class TestPSBTMultisigDescriptorMismatch(BaseTest):

    def test_descriptor_mismatch_clears_descriptor_and_prompts(self):
        """
        Since the upstream merge (SeedSigner/seedsigner#1087) a descriptor is checked the
        moment it is loaded (VerifyMultisigWalletDescriptorView), so the change screen
        no longer finds and clears a mismatched one. This one is a 1-of-2 whose keys end
        in /0/* rather than /{0,1}/*: refused as unsupported and dropped before it can
        identify anything. (It used to reach the change screen, which cleared it and let
        the user skip verification.)
        """
        from embit import psbt
        from embit.descriptor import Descriptor

        psbt_b64 = "cHNidP8BAIkCAAAAAc9dCSh2RcRPfHaT5bNVBpbg0jAekRLqOK+bpN/QA0jeAAAAAAD9////AtAHAAAAAAAAIlEg24shYsV3IRCzlgmMKjAsR4Ad9tX896z7zDAi5q0TU9H3CgAAAAAAACIAIByGQg/VP2aRID62ty40E64HYZeRRsKRGLt8J/76R6stQ04FAE8BBDWHzwSLLGdzgAAAAq3q6nR20JnHR+vKrBQdWxN9C7xU8zNX942mVF7AQpl2ArrdLwVlkGxaatQJ4wwkvypNBKbwOq9hXGLNlKi7rZWAFDUxzXUwAACAAQAAgAAAAIACAACATwEENYfPBHOCZmWAAAACmH6KTXIny0vueRgQFBq4M6oMuG8f1QM0I/RzKQ03bCgCHrF0fyUtV0+FD2N34u/woqb8MAt/o+7Ed58RddhY8zYUCUjSaDAAAIABAACAAAAAgAIAAIAAAQEriBMAAAAAAAAiACBY4WsjDgJXLj3VW222jU1tkIIhT26ce/2efH73BWGGBiICAqyfkrdUO662QBrdvJcSOZMFxniD7M1awm9U0Kb5XCm5RzBEAiAPkQTY84YjFFkpD6MI2cc5rJySqws5fsTQA/8XEZFpbAIgTNVykbEH4Z7bqyzhhy6lty0K8rtCUDCaHNv+47NNIWgBAQMEAQAAAAEFR1IhApL4XO+VE1pPYn5wnRFyJQKVSc9TX2dO6KIBH6jwvgPaIQKsn5K3VDuutkAa3byXEjmTBcZ4g+zNWsJvVNCm+VwpuVKuIgYCkvhc75UTWk9ifnCdEXIlApVJz1NfZ07oogEfqPC+A9ocNTHNdTAAAIABAACAAAAAgAIAAIAAAAAAAAAAACIGAqyfkrdUO662QBrdvJcSOZMFxniD7M1awm9U0Kb5XCm5HAlI0mgwAACAAQAAgAAAAIACAACAAAAAAAAAAAAAAAEBR1IhApYXaczuYbBM/A+EH639Ir2yIB4PxL46dK/I1V1O9aHgIQLa02HCI/+EP+9gGpxHskjYWFN5hZzXY7RRvwV4UF42ylKuIgIClhdpzO5hsEz8D4Qfrf0ivbIgHg/Evjp0r8jVXU71oeAcNTHNdTAAAIABAACAAAAAgAIAAIABAAAAAAAAACICAtrTYcIj/4Q/72AanEeySNhYU3mFnNdjtFG/BXhQXjbKHAlI0mgwAACAAQAAgAAAAIACAACAAQAAAAAAAAAA"

        psbt_obj = psbt.PSBT.from_string(psbt_b64)
        # Seedless (the card multisig flow), so only a descriptor can make the output
        # change: parse with the wallet's real one, then have the user swap in another.
        wallet_descriptor = Descriptor.from_string(
            "wsh(sortedmulti(2,[3531cd75/48h/1h/0h/2h]tpubDEvs8aQCFkexBPVGJoqctrxgK9zeFwejWUWsAn7fKeSbbSUQ8sW6BJHrkKpNGRXwAfk7UWZDKz6amomvE2bo7DzokRtH8gnfweyQZf2ufFz/<0;1>/*,"
            "[0948d268/48h/1h/0h/2h]tpubDEkn1ih27ZcgHeu4tLzDw5EceCBa8hYMhRoCP7QmfijsrxDgchvMEC8ukFncE9Y7qBCBozBzYjEz4ophQ2quGRZsbN2bTziJxpLeK7mHq4L/<0;1>/*))"
        )
        parser = PSBTParser(psbt_obj, multisig_descriptor=wallet_descriptor)
        parser.parse()
        assert parser.num_change_outputs == 1
        assert parser.verified_multisig_descriptor is wallet_descriptor

        self.controller.psbt = psbt_obj
        self.controller.psbt_parser = parser

        mismatch_descriptor = Descriptor.from_string(
            "wsh(sortedmulti(1,[3531cd75/48h/1h/0h/2h]tpubDEvs8aQCFkexBPVGJoqctrxgK9zeFwejWUWsAn7fKeSbbSUQ8sW6BJHrkKpNGRXwAfk7UWZDKz6amomvE2bo7DzokRtH8gnfweyQZf2ufFz/0/*,"
            "[0948d268/48h/1h/0h/2h]tpubDEkn1ih27ZcgHeu4tLzDw5EceCBa8hYMhRoCP7QmfijsrxDgchvMEC8ukFncE9Y7qBCBozBzYjEz4ophQ2quGRZsbN2bTziJxpLeK7mHq4L/0/*))"
        )
        self.controller.multisig_wallet_descriptor = mismatch_descriptor

        destination = seed_views.VerifyMultisigWalletDescriptorView().run()

        assert self.controller.multisig_wallet_descriptor is None
        assert destination.View_cls == seed_views.UnsupportedMultisigDescriptorView

        # A parser built with it directly doesn't trust it either
        parser = PSBTParser(psbt_obj, multisig_descriptor=mismatch_descriptor)
        parser.parse()
        assert parser.verified_multisig_descriptor is None
        assert parser.num_change_outputs == 0
        assert parser.unidentified_change_outputs == [1]



class PSBTSigningFlowTest(FlowTest):
    """
    Shared helpers for flow tests that load a psbt and walk through the signing flow.
    """
    def _load_psbt_for_signing(self, psbt: PSBT, seed: Seed = None):
        """
        Stage the psbt in the Controller and load the signing seed into storage, as if
        both had just been scanned. Each test's sequence then starts at seed selection;
        the parse itself runs when PSBTOverviewView is instantiated.
        """
        self.settings.set_value(SettingsConstants.SETTING__NETWORK, SettingsConstants.REGTEST)
        self.controller.psbt = psbt
        self.controller.storage.set_pending_seed(seed if seed is not None else PSBTTestData.seed)
        self.controller.storage.finalize_pending_seed()


    def _psbt_with_change(self):
        psbt = PSBT.parse(a2b_base64(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_CHANGE, 10_000))
        return psbt



class TestPSBTOwnershipClaimRouting(PSBTSigningFlowTest):
    """
    A psbt whose own description of itself does not hold up, whose arithmetic is
    impossible, or whose change pays our key at a path the user's coordinator software is
    unlikely to check is refused during parsing, before the user is shown anything about
    the transaction. These cover what the user meets when that happens: a warning screen
    that ends the flow, not a crash.
    """

    def test_forged_output_claim_terminates_signing_flow(self):
        """
        A forged ownership claim on an output is framed as a potential attack, so it
        routes to a warning that aborts the signing flow.
        """
        psbt = self._psbt_with_change()
        claim_seed_owns_key(psbt.outputs[0], "m/84h/1h/0h/1/0", foreign_public_key())
        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTOutputOwnershipClaimFailedView, button_data_selection=psbt_views.PSBTOutputOwnershipClaimFailedView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_forged_input_claim_terminates_signing_flow(self):
        """
        A false claim on an input is framed as inconsistent data rather than as an attack,
        but also routes to its own information screen that aborts the signing flow.
        """
        psbt = self._psbt_with_change()
        claim_seed_owns_key(psbt.inputs[0], "m/84h/1h/0h/0/0", foreign_public_key())
        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTInputOwnershipClaimFailedView, button_data_selection=psbt_views.PSBTInputOwnershipClaimFailedView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_surplus_derivation_paths_terminate_signing_flow(self):
        """
        When an output names more derivation paths than its script can use, nothing in
        the psbt says which key it actually pays, so parsing refuses it.

        The parser tests cover why that shape is refusable. This one covers what the user
        gets: a warning that ends the flow, rather than a crash, and without first being
        walked through the details of a transaction about to be discarded.
        """
        other_root = root_for_seed(PSBTTestData.recipient_seed)

        psbt = PSBT.parse(a2b_base64(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_2_INPUTS))

        # Output 2 pays a stranger and carries no derivation path entries of its own.
        # Give it two, so nothing in the psbt says which key it pays.
        for i in range(2):
            derivation_path = bip32.parse_path(f"m/84h/1h/0h/0/{i}")
            psbt.outputs[2].bip32_derivations[other_root.derive(derivation_path).get_public_key()] = \
                DerivationPath(other_root.my_fingerprint, derivation_path)

        self._load_psbt_for_signing(psbt, seed=PSBTTestData.two_input_seed)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTSurplusDerivationPathsView, button_data_selection=0),
            FlowStep(MainMenuView),
        ])


    def test_output_ownership_contradiction_terminates_signing_flow(self):
        """
        When a psbt marks an output as paying us while its script pays a stranger, the
        two cannot both be true, so parsing refuses it.

        The parser tests cover which shapes qualify. This one covers what the user gets:
        a warning that ends the flow, before any transaction detail is rendered.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_2_INPUTS))

        # Output 0 is the wallet's own change. Repoint its script at a stranger but leave
        # its derivation path entry in place, so the psbt still names a key this seed
        # owns on an output that no longer pays it. Note that psbt.tx is rebuilt on every
        # access, so the scriptPubKey has to be set on the output scope itself.
        psbt.outputs[0].script_pubkey = script.p2wpkh(foreign_public_key())

        self._load_psbt_for_signing(psbt, seed=PSBTTestData.two_input_seed)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            # The fork folds the contradiction case into FORGED_OUTPUT_OWNERSHIP, whose
            # refusal view is PSBTOutputOwnershipClaimFailedView.
            FlowStep(psbt_views.PSBTOutputOwnershipClaimFailedView,
                     button_data_selection=psbt_views.PSBTOutputOwnershipClaimFailedView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_mixed_derivation_path_types_terminate_signing_flow(self):
        """
        An input or output filling both derivation path maps at once is refused. The
        check lives in the ownership scan, which runs over inputs as well as outputs, so
        this one plants the shape on an input, the side the parser tests do not cover.

        The fork refuses the shape when both maps name this seed: a script is one type or
        the other, so claiming this seed as both an ecdsa and a taproot key is a
        contradiction. (Upstream refused any scope with both maps populated, even when
        only one named this seed.) It ends the flow at its own warning before any
        transaction detail is rendered.
        """
        root = root_for_seed(PSBTTestData.two_input_seed)

        psbt = PSBT.parse(a2b_base64(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_2_INPUTS))

        # Input 0 already carries a segwit-v0 entry naming this seed. Add a taproot entry
        # beside it that also names this seed, so the two claims contradict each other.
        taproot_path = "m/86h/1h/0h/0/0"
        claim_seed_owns_key(
            psbt.inputs[0], taproot_path,
            root.derive(taproot_path).get_public_key(),
            seed=PSBTTestData.two_input_seed,
            is_taproot=True, leaf_hashes=[],
        )

        self._load_psbt_for_signing(psbt, seed=PSBTTestData.two_input_seed)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTMixedDerivationPathTypesView, button_data_selection=0),
            FlowStep(MainMenuView),
        ])


    def test_missing_input_utxo_terminates_signing_flow(self):
        """
        An input that carries no utxo data gives us no amount to verify, so parsing
        refuses the psbt.

        It ends the flow at its own warning before any transaction detail is rendered.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_2_INPUTS))

        # Input 0 is left intact, so the seed can still sign and the parse gets as far as
        # the amount check.
        psbt.inputs[1].witness_utxo = None
        psbt.inputs[1].non_witness_utxo = None

        self._load_psbt_for_signing(psbt, seed=PSBTTestData.two_input_seed)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTMissingInputUtxoView, button_data_selection=psbt_views.PSBTMissingInputUtxoView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_malformed_op_return_terminates_signing_flow(self):
        """
        An OP_RETURN push that claims more bytes than its script carries is malformed
        rather than hostile, but it is still refused during the parse and routes to a
        warning that aborts the signing flow.
        """
        psbt = self._psbt_with_change()
        truncated_push = script.Script(bytes([OPCODES.OP_RETURN, 10]) + b"abc")
        psbt.outputs.append(create_op_return_output(b"", script_pubkey=truncated_push))
        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTMalformedOpReturnView, button_data_selection=psbt_views.PSBTMalformedOpReturnView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_master_key_claim_terminates_signing_flow(self):
        """
        The psbt claims this seed on an output at a derivation path with no levels, which
        is the seed's master key. That key is a derivation root rather than one any wallet
        receives at. No standard wallet writes an entry at that path.

        It ends the flow at its own warning before any transaction detail is rendered.
        """
        psbt = self._psbt_with_change()
        claim_seed_owns_key(psbt.outputs[0], "m", root_for_seed(PSBTTestData.seed).get_public_key())

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTUnsupportedDerivationPathView, button_data_selection=psbt_views.PSBTUnsupportedDerivationPathView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_missing_input_script_terminates_signing_flow(self):
        """
        The psbt leaves out the witness script that a p2wsh input commits to.

        The flow should stop at PSBTMissingInputScriptView, before any transaction detail
        is rendered.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.MULTISIG_NATIVE_SEGWIT_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.MULTISIG_NATIVE_SEGWIT_CHANGE, 10_000))
        psbt.inputs[0].witness_script = None

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTMissingInputScriptView, button_data_selection=psbt_views.PSBTMissingInputScriptView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_input_script_mismatch_terminates_signing_flow(self):
        """
        The psbt replaces a p2wsh input's witness script with a stranger's. The coin
        really is the user's, but the supplied script hashes to something other than what
        the input's scriptPubKey commits to.

        The flow should stop at PSBTInputScriptMismatchView, before any transaction detail
        is rendered.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.MULTISIG_NATIVE_SEGWIT_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.MULTISIG_NATIVE_SEGWIT_CHANGE, 10_000))
        foreign_multisig_keys = [foreign_public_key(f"m/48h/1h/0h/2h/0/{i}") for i in range(3)]
        psbt.inputs[0].witness_script = script.multisig(2, foreign_multisig_keys)

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTInputScriptMismatchView, button_data_selection=psbt_views.PSBTInputScriptMismatchView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_extraneous_input_script_terminates_signing_flow(self):
        """
        The psbt adds a witness script to a legacy multisig input, in addition to the
        input's own redeem script. The coin really is the user's and the redeem script
        still hashes to the scriptPubKey, but a legacy p2sh multisig input should never
        have a witness script.

        The flow should stop at PSBTExtraneousInputScriptView, before any transaction
        detail is rendered.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.MULTISIG_LEGACY_P2SH_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.MULTISIG_LEGACY_P2SH_CHANGE, 10_000))

        # The extraneous script's content is irrelevant, so an arbitrary script will do
        psbt.inputs[0].witness_script = script.Script(b"\x51")  # OP_TRUE

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTExtraneousInputScriptView, button_data_selection=psbt_views.PSBTExtraneousInputScriptView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_input_ownership_contradiction_terminates_signing_flow(self):
        """
        The psbt claims that our input is also controlled by our key at a second
        derivation path. The input's script uses a different key, so the claim is false.
        That is framed as an attack.

        The flow should stop at PSBTInputOwnershipContradictionView, before any
        transaction detail is rendered.
        """
        decoy_derivation_path = "m/84h/1h/0h/0/9"
        decoy_public_key = root_for_seed(PSBTTestData.seed).derive(decoy_derivation_path).get_public_key()

        psbt = self._psbt_with_change()
        claim_seed_owns_key(psbt.inputs[0], decoy_derivation_path, decoy_public_key)

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTInputOwnershipContradictionView, button_data_selection=psbt_views.PSBTInputOwnershipContradictionView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_unsupported_script_path_terminates_signing_flow(self):
        """
        The psbt's only input has our key in its taproot script tree's one leaf, behind
        an unspendable internal key. This seed can sign it only through a script path
        spend, which is not yet supported.

        The flow should stop at PSBTUnsupportedScriptPathView, before any transaction
        detail is rendered.
        """
        leaf_derivation_path = "m/86h/1h/0h/0/0"
        leaf_public_key = root_for_seed(PSBTTestData.seed).derive(leaf_derivation_path).get_public_key()
        merkle_root = tapleaf_hash(leaf_public_key)

        psbt = PSBT.parse(a2b_base64(PSBTTestData.SINGLE_SIG_TAPROOT_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.SINGLE_SIG_TAPROOT_CHANGE, 10_000))

        inp = psbt.inputs[0]
        set_input_locking_script(inp, p2tr_with_script_tree(NUMS_INTERNAL_KEY, merkle_root))
        inp.taproot_merkle_root = merkle_root
        inp.taproot_bip32_derivations.clear()
        claim_seed_owns_key(inp, leaf_derivation_path, leaf_public_key, is_taproot=True, leaf_hashes=[merkle_root])

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTUnsupportedScriptPathView, button_data_selection=psbt_views.PSBTUnsupportedScriptPathView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_unexpected_change_derivation_path_terminates_signing_flow(self):
        """
        The psbt pays change to our key on a branch that no coordinator software scans.
        The coins stay the user's, but their coordinator software will never look there to
        find them, so this is framed as an attack.

        The flow should stop at PSBTUnexpectedChangeDerivationPathView, before any
        transaction detail is rendered.
        """
        psbt = self._psbt_with_change()
        repoint_change(psbt, "m/84h/1h/0h/2/0")

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTUnexpectedChangeDerivationPathView, button_data_selection=psbt_views.PSBTUnexpectedChangeDerivationPathView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_mixed_base_paths_terminate_signing_flow(self):
        """
        A single sig segwit v0 psbt spends utxos from two of the seed's accounts. The
        added input only has a witness_utxo, so it can't be verified as genuine.

        The flow should stop at PSBTUnverifiableMixedInputBasePathsView, before any
        transaction detail is rendered.
        """
        psbt = self._psbt_with_change()

        # One more of our utxos, from another account
        second_account_derivation_path = "m/84h/1h/7h/0/2"
        public_key = root_for_seed(PSBTTestData.seed).derive(second_account_derivation_path).get_public_key()
        second_input = deepcopy(psbt.inputs[0])
        second_input.bip32_derivations.clear()
        set_input_locking_script(second_input, script.p2wpkh(public_key))
        claim_seed_owns_key(second_input, second_account_derivation_path, public_key)
        psbt.inputs.append(second_input)

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTUnverifiableMixedInputBasePathsView, button_data_selection=psbt_views.PSBTUnverifiableMixedInputBasePathsView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_unsorted_multisig_keys_terminate_signing_flow(self):
        """
        The psbt's multisig change output pays the wallet's own keys, but its script lists
        them in reverse sorted order.

        The flow should stop at PSBTUnsortedMultisigKeysView, before any transaction
        detail is rendered.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.MULTISIG_NATIVE_SEGWIT_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.MULTISIG_NATIVE_SEGWIT_CHANGE, 10_000))

        # Rebuild the change's p2wsh script with its keys in reverse sorted order
        out = psbt.outputs[0]
        m, n, public_keys = PSBTParser._parse_multisig(out.witness_script)
        public_keys.sort(key=lambda public_key: public_key.sec(), reverse=True)
        out.witness_script = script.multisig(m, public_keys)
        out.script_pubkey = script.p2wsh(out.witness_script)

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTUnsortedMultisigKeysView, button_data_selection=psbt_views.PSBTUnsortedMultisigKeysView.DISCARD),
            FlowStep(MainMenuView),
        ])


    def test_wrong_seed_routes_back_to_seed_selection_flow(self):
        """
        The wrong seed for a psbt redirects before any transaction detail is rendered and
        routes back to seed selection with the signing seed cleared so another can be
        picked.
        """
        self._load_psbt_for_signing(self._psbt_with_change(), seed=PSBTTestData.recipient_seed)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTSeedCannotSignView, button_data_selection=psbt_views.PSBTSeedCannotSignView.SELECT_DIFFERENT_SEED),
            FlowStep(psbt_views.PSBTSelectSeedView),
        ])

        assert self.controller.psbt_seed is None
        assert self.controller.psbt_parser is None

        # The psbt itself is kept: the user is choosing a different seed for it, not
        # starting over
        assert self.controller.psbt is not None


    def test_negative_fee_terminates_signing_flow(self):
        """
        A psbt whose outputs spend more than its inputs bring in is malformed rather than
        hostile, but it is still rejected during the parse and routes to a warning that
        aborts the signing flow.
        """
        psbt = self._psbt_with_change()
        psbt.outputs[0].value = sum(inp.utxo.value for inp in psbt.inputs) + 1
        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(psbt_views.PSBTNegativeFeeView, button_data_selection=psbt_views.PSBTNegativeFeeView.DISCARD),
            FlowStep(MainMenuView),
        ])



class TestPSBTForkWarningRouting(PSBTSigningFlowTest):
    """The fork's counterpart of TestPSBTWarningRouting, for the warning it added."""

    def test_distant_change_index_warns_but_allows_signing(self):
        """
        Change far past the input's address index (upstream's 10,000 window, measured from
        the smallest input index) is shown on the fork's risk warning screen, and the user
        can still continue. The fork's own Change Gap Limit is switched off for this; with
        it on (the default) this change is refused outright.
        """
        self.settings.set_value(SettingsConstants.SETTING__CHANGE_INDEX_LOOKAHEAD, 0)

        psbt = self._psbt_with_change()
        repoint_change(psbt, f"m/84h/1h/0h/1/{PSBTParser.CHANGE_ADDRESS_INDEX_WINDOW + 50}")
        self._load_psbt_for_signing(psbt)

        def assert_distant_change_text(view: psbt_views.PSBTRiskWarningView):
            from seedsigner.models.psbt_parser import RiskWarning
            assert RiskWarning.CHANGE_ADDRESS_INDEX_BEYOND_WINDOW in self.controller.psbt_parser.risk_warnings

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTRiskWarningView, before_run=assert_distant_change_text, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView),
        ])

        assert self.controller.psbt_parser.change_data[0]["address_index_beyond_window"] is True



@pytest.mark.skip(reason="Upstream's PSBTWarningView, which the fork does not adopt: the fork "
    "shows PSBTHighFeeWarningView, PSBTRiskWarningView and PSBTNoChangeWarningView instead "
    "(covered by its own flow tests; the distant change warning by "
    "TestPSBTForkWarningRouting).")
class TestPSBTWarningRouting(PSBTSigningFlowTest):
    """
    Some findings are worth a warning but leave the decision to the user. Each applicable
    warning is shown in turn before the transaction details. The user can then continue
    to sign. These cover each warning alone and in the sequences that can occur together.
    """

    def test_distant_change_index_warns_but_allows_signing(self):
        """
        The psbt pays change at an address index far past the one this transaction spends
        from.

        Unlike a change path refusal, the flow should show the distant address warning and
        then let the user carry on to sign, with the transaction detail screens shown as
        usual. The change details screen should be told the address index is distant.
        """
        psbt = self._psbt_with_change()

        # The lone input's key is at index 3, so this is well past the window
        repoint_change(psbt, "m/84h/1h/0h/1/20000")

        self._load_psbt_for_signing(psbt)

        change_details_screen_kwargs = {}

        def capture_change_details_screen(view: psbt_views.PSBTChangeDetailsView):
            """
            Record what the change details View hands its Screen. run_sequence has already
            mocked View.run_screen, so this wrapper records the arguments and then calls
            that mock, leaving the sequence's own bookkeeping intact.
            """
            def wrapper(ScreenClass, **kwargs):
                change_details_screen_kwargs.update(kwargs)
                return View.run_screen(view, ScreenClass, **kwargs)
            view.run_screen = wrapper

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTWarningView, button_data_selection=psbt_views.PSBTWarningView.CONTINUE),
            FlowStep(psbt_views.PSBTWarningView, is_redirect=True),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, before_run=capture_change_details_screen, button_data_selection=psbt_views.PSBTChangeDetailsView.NEXT),
            FlowStep(psbt_views.PSBTFinalizeView, button_data_selection=psbt_views.PSBTFinalizeView.APPROVE_PSBT),
            FlowStep(psbt_views.PSBTSignedQRDisplayView),
        ])

        # The output the warning was about is the one the parse flagged
        assert self.controller.psbt_parser.warnings == [PSBTParser.WARNING__CHANGE_ADDRESS_INDEX_BEYOND_WINDOW]
        assert self.controller.psbt_parser.change_data[0]["address_index_beyond_window"] is True

        # The View passes that flag on to the change details screen
        assert change_details_screen_kwargs["is_address_index_beyond_window"] is True


    def test_high_fee_warning_continues_to_the_distant_change_index_warning(self):
        """
        The psbt pays a 50,000 sat recipient out of a 1 BTC input, so nearly all of the
        input goes to the fee. Its change output also pays a key at an address index far
        past the input's.

        The user should see the high fee warning, then the distant change index warning,
        and then the transaction details.
        """
        psbt = self._psbt_with_change()

        # The lone input's key is at index 3, so this is well past the window
        repoint_change(psbt, "m/84h/1h/0h/1/20000")
        psbt.outputs.append(create_output(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_RECEIVE, 50_000))

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTWarningView, button_data_selection=psbt_views.PSBTWarningView.CONTINUE),
            FlowStep(psbt_views.PSBTWarningView, button_data_selection=psbt_views.PSBTWarningView.CONTINUE),
            FlowStep(psbt_views.PSBTWarningView, is_redirect=True),
            FlowStep(psbt_views.PSBTMathView),
        ])

        assert self.controller.psbt_parser.warnings == [
            PSBTParser.WARNING__HIGH_FEE,
            PSBTParser.WARNING__CHANGE_ADDRESS_INDEX_BEYOND_WINDOW,
        ]


    def test_high_fee_warning_alone_continues_to_the_transaction_details(self):
        """
        The psbt pays a 50,000 sat recipient out of a 1 BTC input, with its change at an
        ordinary address index, so nearly all of the input goes to the fee.

        The user should see the high fee warning and then the transaction details.
        """
        psbt = self._psbt_with_change()
        psbt.outputs.append(create_output(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_RECEIVE, 50_000))

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTWarningView, button_data_selection=psbt_views.PSBTWarningView.CONTINUE),
            FlowStep(psbt_views.PSBTWarningView, is_redirect=True),
            FlowStep(psbt_views.PSBTMathView),
        ])

        assert self.controller.psbt_parser.warnings == [PSBTParser.WARNING__HIGH_FEE]


    def test_no_change_warning_alone_continues_to_the_transaction_details(self):
        """
        The psbt spends its whole 1 BTC input on a single recipient, apart from a 10,000
        sat fee, so no change comes back.

        The user should see the no change warning and then the transaction details.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_1_INPUT))
        input_amount = psbt.inputs[0].utxo.value
        psbt.outputs.append(create_output(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_RECEIVE, input_amount - 10_000))

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTWarningView, button_data_selection=psbt_views.PSBTWarningView.CONTINUE),
            FlowStep(psbt_views.PSBTWarningView, is_redirect=True),
            FlowStep(psbt_views.PSBTMathView),
        ])

        assert self.controller.psbt_parser.warnings == [PSBTParser.WARNING__NO_CHANGE]


    def test_high_fee_warning_continues_to_the_no_change_warning(self):
        """
        The psbt pays a single 50,000 sat recipient out of a 1 BTC input and sends no
        change back, so nearly all of the input goes to the fee.

        The user should see the high fee warning, then the no change warning, and then the
        transaction details.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_RECEIVE, 50_000))

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTWarningView, button_data_selection=psbt_views.PSBTWarningView.CONTINUE),
            FlowStep(psbt_views.PSBTWarningView, button_data_selection=psbt_views.PSBTWarningView.CONTINUE),
            FlowStep(psbt_views.PSBTWarningView, is_redirect=True),
            FlowStep(psbt_views.PSBTMathView),
        ])

        assert self.controller.psbt_parser.warnings == [
            PSBTParser.WARNING__HIGH_FEE,
            PSBTParser.WARNING__NO_CHANGE,
        ]


    def test_op_return_burn_warning_continues_to_the_high_fee_warning(self):
        """
        The psbt pays a 50,000 sat recipient and burns 10,000 sats in an OP_RETURN output
        out of a 1 BTC input, with its change at an ordinary address index, so nearly all
        of the input goes to the fee.

        The user should see the burn warning, then the high fee warning, and then the
        transaction details.
        """
        psbt = self._psbt_with_change()
        psbt.outputs.append(create_output(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_RECEIVE, 50_000))
        psbt.outputs.append(create_op_return_output(b"burn", value=10_000))

        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTWarningView, button_data_selection=psbt_views.PSBTWarningView.CONTINUE),
            FlowStep(psbt_views.PSBTWarningView, button_data_selection=psbt_views.PSBTWarningView.CONTINUE),
            FlowStep(psbt_views.PSBTWarningView, is_redirect=True),
            FlowStep(psbt_views.PSBTMathView),
        ])

        assert self.controller.psbt_parser.warnings == [
            PSBTParser.WARNING__OP_RETURN_BURN,
            PSBTParser.WARNING__HIGH_FEE,
        ]



class TestPSBTOpReturnFlows(PSBTSigningFlowTest):
    """
    Routing through every OP_RETURN output.
    """

    def test_next_walks_every_output(self):
        """
        Should show each OP_RETURN output on one screen, in order, however large its
        payload.
        """
        self._load_psbt_for_signing(create_op_return_psbt([
            create_op_return_output(b"a" * 1_000),
            create_op_return_output(b"b" * 1_000),
        ]))

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.NEXT),
            FlowStep(psbt_views.PSBTOpReturnView, button_data_selection=0),
            FlowStep(psbt_views.PSBTOpReturnView, button_data_selection=0),
            FlowStep(psbt_views.PSBTFinalizeView, button_data_selection=psbt_views.PSBTFinalizeView.APPROVE_PSBT),
            FlowStep(psbt_views.PSBTSignedQRDisplayView),
            FlowStep(MainMenuView),
        ])


    def test_a_bare_op_return_still_gets_a_screen(self):
        """
        Should give a bare OP_RETURN its own screen.
        """
        self._load_psbt_for_signing(create_op_return_psbt([
            create_op_return_output(b"", script_pubkey=script.Script(bytes([OPCODES.OP_RETURN])))
        ]))

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.NEXT),
            FlowStep(psbt_views.PSBTOpReturnView, button_data_selection=0),
            FlowStep(psbt_views.PSBTFinalizeView, button_data_selection=psbt_views.PSBTFinalizeView.APPROVE_PSBT),
            FlowStep(psbt_views.PSBTSignedQRDisplayView),
            FlowStep(MainMenuView),
        ])


    def test_a_transaction_with_only_op_return_outputs_reaches_them(self):
        """
        The psbt spends its whole input, less the fee, into a single OP_RETURN output, so
        there is no recipient and no change.

        The flow should go from the transaction math straight to the OP_RETURN screen,
        rather than to a change screen with no change to show.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_1_INPUT))
        input_amount = psbt.inputs[0].utxo.value
        psbt.outputs.clear()
        psbt.outputs.append(create_op_return_output(b"proof of burn", value=input_amount - 10_000))

        # Fork: a burn is refused unless the user opts in
        self.settings.set_value(SettingsConstants.SETTING__OP_RETURN_BURN, SettingsConstants.OP_RETURN_BURN__WARN)
        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            # Fork: the burn is on the risk warning screen, then the no-change warning
            FlowStep(psbt_views.PSBTRiskWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTNoChangeWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTOpReturnView, button_data_selection=0),
            FlowStep(psbt_views.PSBTFinalizeView, button_data_selection=psbt_views.PSBTFinalizeView.APPROVE_PSBT),
            FlowStep(psbt_views.PSBTSignedQRDisplayView),
            FlowStep(MainMenuView),
        ])



class TestPSBTMultisigDescriptorRouting(PSBTSigningFlowTest):
    """
    Multisig change is checked against the user's descriptor, which the user scans in the
    middle of the signing flow. The user can also skip that check. The tests below cover
    where each outcome leads.
    """

    def _multisig_psbt_with_change(self) -> PSBT:
        psbt = PSBT.parse(a2b_base64(PSBTTestData.MULTISIG_NATIVE_SEGWIT_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.MULTISIG_NATIVE_SEGWIT_CHANGE, 10_000))
        return psbt


    def _descriptor_loader(self, descriptor: str):
        """
        A before_run for the descriptor scan step that feeds the descriptor to the
        decoder, as if its QR had just been read.
        """
        def load_descriptor_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data(descriptor)
        return load_descriptor_into_decoder


    def test_multisig_change_is_verified_when_the_descriptor_arrives(self):
        """
        The user scans the wallet's descriptor from the change screen. The change should
        be verified as soon as the descriptor arrives. The change screen should then show
        the change as verified, with no option to skip.
        """
        self._load_psbt_for_signing(self._multisig_psbt_with_change())

        # The change screen only offers NEXT once its change is verified
        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            # Fork: this fixture's fee is most of its input, which the fork's relative fee
            # check (fee >= 10% of inputs) flags. Upstream measures against non-change
            # outputs, of which there are none.
            FlowStep(psbt_views.PSBTRiskWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.VERIFY_MULTISIG),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.SCAN),
            FlowStep(scan_views.ScanWalletDescriptorView, before_run=self._descriptor_loader(PSBTTestData.MULTISIG_NATIVE_SEGWIT_DESCRIPTOR)),
            FlowStep(seed_views.VerifyMultisigWalletDescriptorView, is_redirect=True),
            FlowStep(seed_views.MultisigWalletDescriptorView, button_data_selection=seed_views.MultisigWalletDescriptorView.RETURN),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.NEXT),
            FlowStep(psbt_views.PSBTFinalizeView, button_data_selection=psbt_views.PSBTFinalizeView.APPROVE_PSBT),
            FlowStep(psbt_views.PSBTSignedQRDisplayView),
        ])

        # The descriptor that arrived is the one recorded as verified
        assert self.controller.psbt_parser.verified_multisig_descriptor is self.controller.multisig_wallet_descriptor


    def test_wrong_descriptor_is_refused_and_another_can_be_scanned(self):
        """
        The user first scans another wallet's descriptor. The user should see the wrong
        descriptor warning. The refused descriptor should be dropped. The warning's back
        button should return to the prompt to scan a descriptor. Scanning the wallet's own
        descriptor should then verify the change.
        """
        self._load_psbt_for_signing(self._multisig_psbt_with_change())

        def assert_refused_descriptor_dropped(view: seed_views.LoadMultisigWalletDescriptorView):
            assert self.controller.multisig_wallet_descriptor is None

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            # Fork: this fixture's fee is most of its input, which the fork's relative fee
            # check (fee >= 10% of inputs) flags. Upstream measures against non-change
            # outputs, of which there are none.
            FlowStep(psbt_views.PSBTRiskWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.VERIFY_MULTISIG),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.SCAN),
            FlowStep(scan_views.ScanWalletDescriptorView, before_run=self._descriptor_loader(PSBTTestData.MULTISIG_NESTED_SEGWIT_DESCRIPTOR)),
            FlowStep(seed_views.VerifyMultisigWalletDescriptorView, is_redirect=True),
            FlowStep(psbt_views.PSBTInputDescriptorMismatchView, screen_return_value=RET_CODE__BACK_BUTTON),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, before_run=assert_refused_descriptor_dropped, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.SCAN),
            FlowStep(scan_views.ScanWalletDescriptorView, before_run=self._descriptor_loader(PSBTTestData.MULTISIG_NATIVE_SEGWIT_DESCRIPTOR)),
            FlowStep(seed_views.VerifyMultisigWalletDescriptorView, is_redirect=True),
            FlowStep(seed_views.MultisigWalletDescriptorView, button_data_selection=seed_views.MultisigWalletDescriptorView.RETURN),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.NEXT),
            FlowStep(psbt_views.PSBTFinalizeView),
        ])

        # The second descriptor is the one recorded as verified
        assert self.controller.psbt_parser.verified_multisig_descriptor is self.controller.multisig_wallet_descriptor


    def test_change_the_descriptor_does_not_derive_terminates_signing_flow(self):
        """
        The psbt's change pays a different quorum and omits its global xpubs. The user
        scans the wallet's own descriptor, which does not derive the change's address.

        Fork: with no global xpubs the fork never presumes that output is change; it is
        held back as a payment and PSBTIdentifyChangeView offers to load the descriptor.
        The wallet's own descriptor derives the input, so it is accepted; re-read with
        it, the other quorum's output still isn't the user's, so it stays a payment and
        the user is told the descriptor doesn't identify it.
        """
        psbt = self._multisig_psbt_with_change()
        repoint_at_a_different_quorum(psbt)
        psbt.xpubs.clear()
        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTIdentifyChangeView, button_data_selection=psbt_views.PSBTIdentifyChangeView.LOAD_DESCRIPTOR),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.SCAN),
            FlowStep(scan_views.ScanWalletDescriptorView, before_run=self._descriptor_loader(PSBTTestData.MULTISIG_NATIVE_SEGWIT_DESCRIPTOR)),
            FlowStep(seed_views.VerifyMultisigWalletDescriptorView, is_redirect=True),
            FlowStep(seed_views.MultisigWalletDescriptorView, button_data_selection=seed_views.MultisigWalletDescriptorView.RETURN),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTIdentifyChangeView, button_data_selection=psbt_views.PSBTIdentifyChangeView.CONTINUE),
        ])

        psbt_parser = self.controller.psbt_parser
        assert psbt_parser.verified_multisig_descriptor is self.controller.multisig_wallet_descriptor
        assert psbt_parser.unidentified_change_outputs == [0]
        assert psbt_parser.num_change_outputs == 0



    def test_self_transfer_the_descriptor_does_not_derive_terminates_signing_flow(self):
        """
        Ahead of the wallet's change, the psbt pays a self-transfer to a different quorum
        and omits its global xpubs. The user scans the wallet's own descriptor.

        Fork: with no global xpubs the fork never presumes that output is change; it is
        held back as a payment and PSBTIdentifyChangeView offers to load the descriptor.
        The wallet's own descriptor derives the input, so it is accepted; re-read with
        it, the other quorum's output still isn't the user's, so it stays a payment and
        the user is told the descriptor doesn't identify it.
        """
        psbt = self._multisig_psbt_with_change()
        psbt.outputs.insert(0, deepcopy(psbt.outputs[0]))
        repoint_at_a_different_quorum(psbt)
        psbt.xpubs.clear()
        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTIdentifyChangeView, button_data_selection=psbt_views.PSBTIdentifyChangeView.LOAD_DESCRIPTOR),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.SCAN),
            FlowStep(scan_views.ScanWalletDescriptorView, before_run=self._descriptor_loader(PSBTTestData.MULTISIG_NATIVE_SEGWIT_DESCRIPTOR)),
            FlowStep(seed_views.VerifyMultisigWalletDescriptorView, is_redirect=True),
            FlowStep(seed_views.MultisigWalletDescriptorView, button_data_selection=seed_views.MultisigWalletDescriptorView.RETURN),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTIdentifyChangeView, button_data_selection=psbt_views.PSBTIdentifyChangeView.CONTINUE),
        ])

        psbt_parser = self.controller.psbt_parser
        assert psbt_parser.verified_multisig_descriptor is self.controller.multisig_wallet_descriptor
        assert psbt_parser.unidentified_change_outputs == [0]
        assert psbt_parser.num_change_outputs == 1



    @pytest.mark.skip(reason="The fork shows unresolved-cosigner multisig change as a payment (PSBTIdentifyChangeView) rather than as unverified change, so upstream's PSBTUnverifiedChangeWarningView is a safety net it does not reach from a parse.")
    def test_skipping_unverified_change_warns_before_signing(self):
        """
        The psbt omits its global xpubs, so its change is unverified. Skipping
        verification should lead to the unverified change warning. Its back button should
        return to the change screen. Proceeding should continue on to signing. BACK from
        the signing screen should return to the change screen, not to the warning.
        """
        psbt = self._multisig_psbt_with_change()
        psbt.xpubs.clear()
        self._load_psbt_for_signing(psbt)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            # Fork: this fixture's fee is most of its input, which the fork's relative fee
            # check (fee >= 10% of inputs) flags. Upstream measures against non-change
            # outputs, of which there are none.
            FlowStep(psbt_views.PSBTRiskWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.SKIP_VERIFICATION),
            FlowStep(psbt_views.PSBTUnverifiedChangeWarningView, screen_return_value=RET_CODE__BACK_BUTTON),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.SKIP_VERIFICATION),
            FlowStep(psbt_views.PSBTUnverifiedChangeWarningView, button_data_selection=psbt_views.PSBTUnverifiedChangeWarningView.PROCEED_ANYWAY),
            FlowStep(psbt_views.PSBTFinalizeView, screen_return_value=RET_CODE__BACK_BUTTON),
            FlowStep(psbt_views.PSBTChangeDetailsView),
        ])


    @pytest.mark.skip(reason="The fork shows unresolved-cosigner multisig change as a payment (PSBTIdentifyChangeView) rather than as unverified change, so upstream's PSBTUnverifiedChangeWarningView is a safety net it does not reach from a parse.")
    def test_proceeding_past_unverified_change_shows_the_next_change_output(self):
        """
        The psbt sends a self-transfer and then change back to the wallet. It omits its
        global xpubs, so the self-transfer and the change are both unverified. Proceeding
        past the warning for the self-transfer should lead to the change screen, not
        straight to signing.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.MULTISIG_NATIVE_SEGWIT_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.MULTISIG_NATIVE_SEGWIT_SELF_TRANSFER, 10_000))
        psbt.outputs.append(create_output(PSBTTestData.MULTISIG_NATIVE_SEGWIT_CHANGE, 10_000))
        psbt.xpubs.clear()
        self._load_psbt_for_signing(psbt)

        # The self-transfer counts toward what is being sent, so its fee warning comes
        # first (the fork's own fee warning screens)
        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTHighFeeWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTRiskWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.SKIP_VERIFICATION),
            FlowStep(psbt_views.PSBTUnverifiedChangeWarningView, button_data_selection=psbt_views.PSBTUnverifiedChangeWarningView.PROCEED_ANYWAY),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.SKIP_VERIFICATION),
            FlowStep(psbt_views.PSBTUnverifiedChangeWarningView, button_data_selection=psbt_views.PSBTUnverifiedChangeWarningView.PROCEED_ANYWAY),
            FlowStep(psbt_views.PSBTFinalizeView),
        ])


    def test_backing_out_of_the_descriptor_screen_drops_its_verification(self):
        """
        The user scans the wallet's descriptor, then backs out of the descriptor screen
        and cancels back to the change screen. The change screen should not show the
        change as verified.
        """
        self._load_psbt_for_signing(self._multisig_psbt_with_change())

        # The change screen only offers SKIP_VERIFICATION while its change is unverified
        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            # Fork: this fixture's fee is most of its input, which the fork's relative fee
            # check (fee >= 10% of inputs) flags. Upstream measures against non-change
            # outputs, of which there are none.
            FlowStep(psbt_views.PSBTRiskWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.VERIFY_MULTISIG),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.SCAN),
            FlowStep(scan_views.ScanWalletDescriptorView, before_run=self._descriptor_loader(PSBTTestData.MULTISIG_NATIVE_SEGWIT_DESCRIPTOR)),
            FlowStep(seed_views.VerifyMultisigWalletDescriptorView, is_redirect=True),
            FlowStep(seed_views.MultisigWalletDescriptorView, screen_return_value=RET_CODE__BACK_BUTTON),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.CANCEL),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.SKIP_VERIFICATION),
            FlowStep(psbt_views.PSBTFinalizeView),
        ])

        assert self.controller.psbt_parser.verified_multisig_descriptor is None


    def test_unsupported_descriptor_is_refused_at_scan(self):
        """
        From the change screen, the user scans a descriptor with a fixed key. The user
        should see the unsupported descriptor warning, which returns to the prompt to scan
        a descriptor. The descriptor should not be kept.
        """
        self._load_psbt_for_signing(self._multisig_psbt_with_change())

        # The wallet's descriptor with its first key fixed at a single child
        descriptor_str = PSBTTestData.MULTISIG_NATIVE_SEGWIT_DESCRIPTOR.split("#")[0]
        fixed_key_descriptor_str = descriptor_str.replace("/<0;1>/*", "/0/3", 1)

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            # Fork: this fixture's fee is most of its input, which the fork's relative fee
            # check (fee >= 10% of inputs) flags. Upstream measures against non-change
            # outputs, of which there are none.
            FlowStep(psbt_views.PSBTRiskWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.VERIFY_MULTISIG),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.SCAN),
            FlowStep(scan_views.ScanWalletDescriptorView, before_run=self._descriptor_loader(fixed_key_descriptor_str)),
            FlowStep(seed_views.VerifyMultisigWalletDescriptorView, is_redirect=True),
            FlowStep(seed_views.UnsupportedMultisigDescriptorView, button_data_selection=0),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.CANCEL),
            FlowStep(psbt_views.PSBTChangeDetailsView),
        ])

        assert self.controller.multisig_wallet_descriptor is None


    def test_multi_descriptor_is_refused_at_scan(self):
        """
        From the change screen, the user scans a Specter wallet export. Its descriptor is
        the wallet's descriptor changed from sortedmulti() to multi(), which keeps its
        keys in one fixed order. The user should see the unsupported descriptor warning,
        which returns to the prompt to scan a descriptor. The descriptor should not be
        kept.
        """
        self._load_psbt_for_signing(self._multisig_psbt_with_change())

        # A plain-text descriptor QR is only read as a descriptor if it contains
        # "sortedmulti", so the multi() descriptor arrives in a Specter wallet export.
        descriptor_str = PSBTTestData.MULTISIG_NATIVE_SEGWIT_DESCRIPTOR.split("#")[0]
        multi_descriptor_str = json.dumps({
            "label": "multi",
            "descriptor": descriptor_str.replace("sortedmulti(", "multi("),
        })

        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            # Fork: this fixture's fee is most of its input, which the fork's relative fee
            # check (fee >= 10% of inputs) flags. Upstream measures against non-change
            # outputs, of which there are none.
            FlowStep(psbt_views.PSBTRiskWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.VERIFY_MULTISIG),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.SCAN),
            FlowStep(scan_views.ScanWalletDescriptorView, before_run=self._descriptor_loader(multi_descriptor_str)),
            FlowStep(seed_views.VerifyMultisigWalletDescriptorView, is_redirect=True),
            FlowStep(seed_views.UnsupportedMultisigDescriptorView, button_data_selection=0),
            FlowStep(seed_views.LoadMultisigWalletDescriptorView, button_data_selection=seed_views.LoadMultisigWalletDescriptorView.CANCEL),
            FlowStep(psbt_views.PSBTChangeDetailsView),
        ])

        assert self.controller.multisig_wallet_descriptor is None


    def test_change_and_self_transfer_screens_leave_the_verify_buttons_unchanged(self):
        """
        The psbt sends a self-transfer and then change back to the wallet. The user skips
        verification on the self-transfer screen and then on the change screen. Afterward
        the View's verify buttons should still have different labels, so the self-transfer
        screen's label can't carry over to the change screen.
        """
        psbt = PSBT.parse(a2b_base64(PSBTTestData.MULTISIG_NATIVE_SEGWIT_1_INPUT))
        psbt.outputs.append(create_output(PSBTTestData.MULTISIG_NATIVE_SEGWIT_SELF_TRANSFER, 10_000))
        psbt.outputs.append(create_output(PSBTTestData.MULTISIG_NATIVE_SEGWIT_CHANGE, 10_000))
        self._load_psbt_for_signing(psbt)

        # The self-transfer counts toward what is being sent, so its fee warning comes
        # first (the fork's own fee warning screens)
        self.run_sequence([
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView),
            FlowStep(psbt_views.PSBTHighFeeWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTRiskWarningView, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.SKIP_VERIFICATION),
            FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.SKIP_VERIFICATION),
            FlowStep(psbt_views.PSBTFinalizeView),
        ])

        # The verify buttons are class attributes, shared by every test in the run. So an
        # earlier test may already have relabeled one by the time this test starts.
        # Checking that the verify buttons still have different labels doesn't depend on
        # which test runs first.
        assert psbt_views.PSBTChangeDetailsView.VERIFY_MULTISIG.button_label != psbt_views.PSBTChangeDetailsView.VERIFY_MULTISIG_ADDR.button_label
