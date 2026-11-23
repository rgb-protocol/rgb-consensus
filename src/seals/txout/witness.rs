// Bitcoin protocol single-use-seals library.
//
// SPDX-License-Identifier: Apache-2.0
//
// Written in 2019-2024 by
//     Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
//
// Copyright (C) 2019-2024 LNP/BP Standards Association. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::marker::PhantomData;

use bitcoin::{Transaction as Tx, Txid};

use super::{TxoSeal, VerifyError};
use crate::commit_verify::mpc;
use crate::dbc;
use crate::single_use_seals::SealWitness;

/// Witness of a bitcoin-based seal being closed. Includes both transaction and
/// extra-transaction data.
#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct Witness<D: dbc::Proof> {
    /// Witness transaction: transaction which contains commitment to the
    /// message over which the seal is closed.
    pub tx: Tx,

    /// Transaction id of the witness transaction above.
    pub txid: Txid,

    /// Deterministic bitcoin commitment proof from the anchor.
    pub proof: D,

    #[doc(hidden)]
    pub _phantom: PhantomData<D>,
}

impl<D: dbc::Proof> Witness<D> {
    /// Constructs witness from a witness transaction and extra-transaction
    /// proof, taken from an anchor.
    pub fn with(tx: Tx, dbc: D) -> Witness<D> {
        Witness {
            txid: tx.compute_txid(),
            tx,
            proof: dbc,
            _phantom: default!(),
        }
    }
}

impl<Seal: TxoSeal, Dbc: dbc::Proof> SealWitness<Seal> for Witness<Dbc> {
    type Message = mpc::Commitment;
    type Error = VerifyError<Dbc::Error>;

    fn verify_seal(&self, seal: &Seal, msg: &Self::Message) -> Result<(), Self::Error> {
        // 1. The seal must match tx inputs
        let outpoint = seal.outpoint().ok_or(VerifyError::NoWitnessTxid)?;
        // The null outpoint is not a UTXO: only coinbases spend it, and every block has a
        // distinct one, so a seal on it would close once per block.
        if outpoint.is_null() {
            return Err(VerifyError::NullSeal);
        }
        if !self
            .tx
            .input
            .iter()
            .any(|txin| txin.previous_output == outpoint)
        {
            return Err(VerifyError::WitnessNotClosingSeal(outpoint));
        }

        // 2. Verify DBC with the giving closing method
        self.proof.verify(msg, &self.tx).map_err(VerifyError::Dbc)
    }

    fn verify_many_seals<'seal>(
        &self,
        seals: impl IntoIterator<Item = &'seal Seal>,
        msg: &Self::Message,
    ) -> Result<(), Self::Error>
    where
        Seal: 'seal,
    {
        for seal in seals {
            // 1. Each seal must match tx inputs
            let outpoint = seal.outpoint().ok_or(VerifyError::NoWitnessTxid)?;
            // The null outpoint can never be closed (see `verify_seal`).
            if outpoint.is_null() {
                return Err(VerifyError::NullSeal);
            }
            if !self
                .tx
                .input
                .iter()
                .any(|txin| txin.previous_output == outpoint)
            {
                return Err(VerifyError::WitnessNotClosingSeal(outpoint));
            }
        }

        // 2. Verify DBC with the giving closing method
        self.proof.verify(msg, &self.tx).map_err(VerifyError::Dbc)
    }
}

#[cfg(test)]
mod test {
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness as TxWitness,
    };

    use super::{VerifyError, Witness};
    use crate::commit_verify::mpc;
    use crate::dbc::opret::OpretProof;
    use crate::seals::txout::BlindSeal;
    use crate::single_use_seals::SealWitness;

    fn tx_spending(prevouts: &[OutPoint]) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: prevouts
                .iter()
                .map(|prevout| TxIn {
                    previous_output: *prevout,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: TxWitness::new(),
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    /// A seal on the null outpoint (all-zero txid, vout 0xFFFFFFFF) is never closed, whatever the
    /// witness: neither by a coinbase, whose only input spends the null outpoint (a distinct
    /// coinbase in every block would close it again and again), nor by a non-coinbase transaction
    /// that also spends it (invalid on chain, but phase 1 of validation never checks the chain).
    #[test]
    fn null_seal_is_never_closed() {
        let null_outpoint = OutPoint::null();
        let seal = BlindSeal::<Txid>::with_blinding(null_outpoint.txid, null_outpoint.vout, 0);
        let other = OutPoint::new(Txid::from_byte_array([1u8; 32]), 0);
        let coinbase = tx_spending(&[null_outpoint]);
        assert!(coinbase.is_coinbase());
        let non_coinbase = tx_spending(&[other, null_outpoint]);
        assert!(!non_coinbase.is_coinbase());

        // The DBC proof is a stand-in: the null seal is rejected before it is ever verified.
        let msg = mpc::Commitment::from([0u8; 32]);
        for tx in [coinbase, non_coinbase] {
            let witness = Witness::with(tx, OpretProof::default());
            assert!(matches!(witness.verify_seal(&seal, &msg), Err(VerifyError::NullSeal)));
            assert!(matches!(witness.verify_many_seals([&seal], &msg), Err(VerifyError::NullSeal)));
        }
    }
}
