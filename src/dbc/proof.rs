// Deterministic bitcoin commitments library.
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

use std::error::Error;
use std::fmt::Debug;
use std::str::FromStr;

use bitcoin::Transaction as Tx;
use strict_encoding::{StrictDecode, StrictDeserialize, StrictDumb, StrictEncode, StrictSerialize};

use crate::commit_verify::mpc;
use crate::LIB_NAME_BPCORE;

/// Trait defining DBC method - or enumberation of allowed DBC methods used by
/// proofs, single-use-seals etc.
pub trait DbcMethod:
    Copy
    + Eq
    + Ord
    + std::hash::Hash
    + strict_encoding::StrictDumb
    + strict_encoding::StrictEncode
    + strict_encoding::StrictDecode
{
}

/// wrong deterministic bitcoin commitment closing method id '{0}'.
#[derive(Clone, PartialEq, Eq, Debug, Display, Error, From)]
#[display(doc_comments)]
pub struct MethodParseError(pub String);

/// Method of DBC construction.
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug, Display)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(crate = "serde_crate", rename_all = "camelCase")
)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB_NAME_BPCORE, tags = repr, into_u8, try_from_u8)]
#[repr(u8)]
pub enum Method {
    /// OP_RETURN commitment present in the first OP_RETURN-containing
    /// transaction output.
    #[display("opret1st")]
    #[strict_type(dumb)]
    OpretFirst = 0x00,

    /// Taproot-based OP_RETURN commitment present in the first Taproot
    /// transaction output.
    #[display("tapret1st")]
    TapretFirst = 0x01,
}

impl DbcMethod for Method {}

impl Method {
    /// Checks that the first output of the transaction which can host a
    /// deterministic bitcoin commitment (i.e. the first one being either an
    /// OP_RETURN or a taproot output) is the one this method commits to.
    ///
    /// Each method alone only looks for the first output of its own kind, so
    /// without this rule a transaction having both an OP_RETURN and a taproot
    /// output could host two distinct commitments.
    pub(super) fn verify_output<E: Error>(self, tx: &Tx) -> Result<(), ProofError<E>> {
        let output_method = tx
            .output
            .iter()
            .find_map(|out| {
                if out.script_pubkey.is_op_return() {
                    Some(Method::OpretFirst)
                } else if out.script_pubkey.is_p2tr() {
                    Some(Method::TapretFirst)
                } else {
                    None
                }
            })
            .ok_or(ProofError::NoDbcOutput)?;
        if output_method != self {
            return Err(ProofError::MethodMismatch(output_method));
        }
        Ok(())
    }
}

/// Errors verifying a DBC proof against a transaction.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(crate = "serde_crate", rename_all = "camelCase")
)]
#[display(doc_comments)]
pub enum ProofError<E: Error> {
    /// transaction has no taproot or OP_RETURN output.
    NoDbcOutput,

    /// first taproot or OP_RETURN output of the transaction can only host a
    /// {0} commitment, which doesn't match the method of the proof.
    MethodMismatch(Method),

    /// Error verifying the commitment in the output selected by the method.
    #[display(inner)]
    Commitment(E),
}

impl FromStr for Method {
    type Err = MethodParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_lowercase() {
            s if s == Method::OpretFirst.to_string() => Method::OpretFirst,
            s if s == Method::TapretFirst.to_string() => Method::TapretFirst,
            _ => return Err(MethodParseError(s.to_owned())),
        })
    }
}

/// Deterministic bitcoin commitment proof types.
pub trait Proof<M: DbcMethod = Method>:
    Clone + Eq + Debug + StrictSerialize + StrictDeserialize + StrictDumb
{
    /// Verification error.
    type Error: Error;

    /// Returns a single-use seal closing method used by the DBC proof.
    fn method(&self) -> M;

    /// Verifies DBC proof against the provided transaction.
    ///
    /// The commitment must be in the first output of the transaction which is
    /// either an OP_RETURN or a taproot one, and the kind of that output must
    /// match the method of the proof.
    fn verify(&self, msg: &mpc::Commitment, tx: &Tx) -> Result<(), Self::Error>;
}

#[cfg(test)]
mod test {
    use amplify::Bytes32;
    use bitcoin::absolute::LockTime;
    use bitcoin::key::{Secp256k1, UntweakedPublicKey};
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, ScriptBuf, TxOut};

    use super::*;
    use crate::commit_verify::{ConvolveCommit, EmbedCommitVerify};
    use crate::dbc::opret::{OpretFirst, OpretProof};
    use crate::dbc::tapret::{TapretPathProof, TapretProof};

    fn tx_with(scripts: impl IntoIterator<Item = ScriptBuf>) -> Tx {
        Tx {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: scripts
                .into_iter()
                .map(|script_pubkey| TxOut {
                    value: Amount::ZERO,
                    script_pubkey,
                })
                .collect(),
        }
    }

    /// A proof only verifies when the first output being either an OP_RETURN or a taproot one is
    /// of the kind of its method, even if the transaction does commit to the message in the first
    /// output of that kind: otherwise a transaction with both kinds of output could host two
    /// distinct commitments, each one with a valid proof.
    #[test]
    fn commitment_must_be_in_first_dbc_output() {
        let msg = mpc::Commitment::from(Bytes32::from([0x42; 32]));
        let internal_pk = UntweakedPublicKey::from_str(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap();
        let other = ScriptBuf::from_bytes(vec![0x00, 0x14].into_iter().chain([0x11; 20]).collect());
        let opret = ScriptBuf::from_bytes(vec![0x6a]);
        let p2tr = ScriptBuf::new_p2tr(&Secp256k1::new(), internal_pk, None);
        let supplement = TapretProof {
            path_proof: TapretPathProof::root(0),
            internal_pk,
        };

        // no output able to host a commitment
        let tx = tx_with([other.clone()]);
        assert_eq!(OpretProof::default().verify(&msg, &tx), Err(ProofError::NoDbcOutput));
        assert_eq!(supplement.verify(&msg, &tx), Err(ProofError::NoDbcOutput));

        for opret_first in [true, false] {
            let dbc_outputs = if opret_first {
                [opret.clone(), p2tr.clone()]
            } else {
                [p2tr.clone(), opret.clone()]
            };
            let scripts = [other.clone()].into_iter().chain(dbc_outputs);

            let mut opret_tx = tx_with(scripts.clone());
            let opret_proof =
                EmbedCommitVerify::<_, OpretFirst>::embed_commit(&mut opret_tx, &msg).unwrap();
            let (tapret_tx, tapret_proof) =
                tx_with(scripts).convolve_commit(&supplement, &msg).unwrap();

            let (opret_res, tapret_res) =
                (opret_proof.verify(&msg, &opret_tx), tapret_proof.verify(&msg, &tapret_tx));
            if opret_first {
                assert_eq!(opret_res, Ok(()));
                assert_eq!(tapret_res, Err(ProofError::MethodMismatch(Method::OpretFirst)));
            } else {
                assert_eq!(opret_res, Err(ProofError::MethodMismatch(Method::TapretFirst)));
                assert_eq!(tapret_res, Ok(()));
            }
        }
    }
}
