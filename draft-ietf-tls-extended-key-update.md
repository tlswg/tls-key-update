---
title: Extended Key Update for Transport Layer Security (TLS) 1.3

abbrev: Extended Key Update for TLS
docname: draft-ietf-tls-extended-key-update-latest
category: std
updates: 9261, 9846

ipr: trust200902
submissiontype: IETF
area: "Security"
workgroup: "Transport Layer Security"
keyword: Internet-Draft

stand_alone: yes
pi:
  rfcedstyle: yes
  toc: yes
  tocindent: yes
  sortrefs: yes
  symrefs: yes
  strict: yes
  comments: yes
  inline: yes
  text-list-symbols: -o*+
  docmapping: yes
author:
 -
      ins: H. Tschofenig
      name: Hannes Tschofenig
      email: hannes.tschofenig@gmx.net
      org: Siemens
 -
      ins: T. Reddy
      name: Tirumaleswar Reddy
      email: kondtir@gmail.com
      org: Nokia
 -
      ins: M. Tüxen
      name: Michael Tüxen
      email: tuexen@fh-muenster.de
      org: Münster Univ. of Applied Sciences
 -
      ins: S. Fries
      name: Steffen Fries
      email: steffen.fries@siemens.com
      org: Siemens
 -
      ins: "Y. Rosomakho"
      fullname: Yaroslav Rosomakho
      organization: Zscaler
      email: yrosomakho@zscaler.com

normative:

informative:
  I-D.ietf-tls-ecdhe-mlkem:
  I-D.ietf-tls-mlkem:
  RFC9958:
  ANSSI:
     author:
        org: ANSSI
     title: Recommendations for securing networks with IPsec, Technical Report
     target: https://cyber.gouv.fr/sites/default/files/2012/09/NT_IPsec_EN.pdf
     date: August 2015
  TLS-Ext-Registry:
     author:
        org: IANA
     title: Transport Layer Security (TLS) Extensions
     target: https://www.iana.org/assignments/tls-extensiontype-values
     date: November 2023
  TLS-Param-Registry:
     author:
        org: IANA
     title: Transport Layer Security (TLS) Parameters
     target: https://www.iana.org/assignments/tls-parameters
     date: November 2023
  CCG16:
     author:
        org: IEEE
     title: "On Post-compromise Security"
     target: https://doi.org/10.1109/csf.2016.19
     date: August 2016


--- abstract

TLS 1.3 ensures forward secrecy by performing an ephemeral Diffie-Hellman key exchange
during the initial handshake, protecting past communications even if a party's
long-term keys (typically a private key with a corresponding certificate) are later
compromised.

While the built-in KeyUpdate mechanism allows application traffic keys to be refreshed
during a session, it does not incorporate fresh entropy from a new key exchange and
therefore does not provide post-compromise security. This limitation can pose a security
risk in long-lived sessions, such as those found in industrial IoT or telecommunications
environments.

To address this, this specification defines an extended key update mechanism that
performs a fresh execution of the key exchange negotiated during the initial handshake
within an active session to support post-compromise security.

By forcing attackers to exfiltrate new key material repeatedly, this approach mitigates
the risks associated with static key compromise. Regular renewal of session keys helps
contain the impact of such compromises. The extension is applicable to both TLS 1.3
and DTLS 1.3.

--- middle

#  Introduction

The Transport Layer Security (TLS) 1.3 protocol {{!TLS=RFC9846}} provides forward secrecy by using
fresh ephemeral key exchange during the initial handshake. In the base protocol,
this key exchange is performed with (EC)DHE. By registering new NamedGroup codepoints,
TLS specifications also define hybrid and post-quantum key exchange mechanisms for
the same purpose. This ensures that encrypted communication remains confidential even
if an attacker later obtains a party's long-term private key, protecting against passive
adversaries who record encrypted traffic for later decryption.

TLS 1.3 also includes a KeyUpdate mechanism that allows traffic keys to be refreshed
during an established session. However, this mechanism does not provide
post-compromise security, as it applies only a key derivation function to the
previous application traffic secret as input. While this design is generally sufficient
for short-lived connections, it may present security limitations in scenarios where
sessions persist for extended periods, such as in industrial IoT or telecommunications
systems, where continuous availability is critical and session renegotiation or resumption
is impractical.

Earlier versions of TLS supported session renegotiation, which allowed peers to negotiate
fresh keying material, including performing new Diffie-Hellman exchanges during the
session lifetime. Due to protocol complexity and known vulnerabilities, renegotiation
was first restricted by {{?TLS-RENEGOTIATION=RFC5746}} and ultimately removed in TLS 1.3. While the
KeyUpdate message was introduced to offer limited rekeying functionality, it does
not fulfill the same cryptographic role as renegotiation and cannot refresh
the TLS main secret and consequently cannot derive new secrets from fresh key
exchange input. This limitation applies regardless of whether the session was
established with traditional (EC)DHE, a post-quantum/traditional (PQ/T) hybrid exchange,
or a post-quantum KEM exchange.

Security guidance from national agencies, such as ANSSI (France {{ANSSI}}), recommends the
periodic renewal of cryptographic keys during long-lived sessions to limit the
impact of key compromise. This approach encourages designs that force an
attacker to perform dynamic key exfiltration, as defined in {{?CONFIDENTIALITY=RFC7624}}. Dynamic
key exfiltration refers to attack scenarios where an adversary must repeatedly
extract fresh keying material to maintain access to protected data, increasing
operational cost and risk for the attacker. In contrast, static key exfiltration,
where the TLS main secret is extracted once and reused, poses a greater long-term
threat, especially when session keys are not refreshed with fresh key exchange input
rather than key derivation.

This specification defines a TLS extension that introduces an extended key update
mechanism for sessions established with traditional (EC)DHE, hybrid
PQ/T hybrid key exchange, or post-quantum KEM exchange. Unlike the
standard key update, this mechanism allows peers to inject fresh key exchange
input from the negotiated mechanism into an active session. By periodically
rerunning the negotiated key exchange, this extension enables the derivation of
new traffic keys. Compromise of prior traffic keys does not suffice to
derive the new traffic keys. As noted in
{{Appendix F of !TLS=RFC9846}},
this approach mitigates the risk of static key exfiltration and shifts the attacker
burden toward dynamic key exfiltration.

The proposed extension is applicable to both TLS 1.3 {{TLS}} and DTLS 1.3  {{!DTLS=RFC9147}}. For clarity,
the term "TLS" is used throughout this document to refer to both protocols unless
otherwise specified.

# Terminology and Requirements Language {#term}

{::boilerplate bcp14-tagged}

In this document, "standard key update" refers to the KeyUpdate procedure
defined in {{Section 4.7.3 of TLS}}, with traffic secret derivation as
specified in {{Section 7.2 of TLS}}. "Extended key update" refers to the
procedure specified in this document.

For terminology regarding traditional and PQ/T hybrid algorithms please
see {{?RFC9794}}.

In this document, we use the term post-compromise security, as defined in
{{CCG16}}. The threat model in {{threat-model}} describes the assumed
compromise of connection state and the conditions for recovery.

Unless otherwise specified, all references to traffic keys in this document
refer to application traffic keys and because the Extended Key Update procedure
occurs after the handshake phase has completed, no handshake traffic keys
are involved.

In this document, send key refers to the \[sender\]_write_key, and receive key
refers to the \[receiver\]_write_key. These keys are derived from the active
client_application_traffic_secret_N and server_application_traffic_secret_N,
as defined in (D)TLS 1.3 {{TLS}}, and are replaced with new ones
after each successful Extended Key Update.

Generation N refers to client_/server_application_traffic_secret_N,
exporter_secret_N, and transcript_hash_N. Generation 0 is established by
the initial handshake, and each Extended Key Update establishes the next
generation, following {{Section 7.2 of TLS}}.

# Negotiating the Extended Key Update

Client and servers use the TLS flags extension
{{!TLS-FLAGS=I-D.ietf-tls-tlsflags}} to indicate support for the functionality
defined in this document.  We call this flag "Extended_Key_Update"
flag.

The "Extended_Key_Update" flag proposed by the client in the
ClientHello (CH) MUST be acknowledged in the EncryptedExtensions
(EE), if the server also supports the functionality defined in this
document and is configured to use it.

If the "Extended_Key_Update" flag is not set, servers ignore any of the
functionality specified in this document and applications that
require post-compromise security will have to initiate a full
handshake.

# Extended Key Update Messages {#ext-key-update}

If the client and server agree to use the extended key update mechanism,
the standard key update MUST NOT be used. In this case, the extended key
update fully replaces the standard key update functionality.

Implementations that receive a standard `KeyUpdate` message after
successfully negotiating the Extended Key Update functionality MUST
terminate the connection with an `"unexpected_message"` alert.

The extended key update messages are signaled in a new handshake message named
`ExtendedKeyUpdate` (EKU), with an internal uint8 message subtype indicating its role.
This specification defines three ExtendedKeyUpdate message subtypes:

- `key_update_request` (0)
- `key_update_response` (1)
- `key_update_finish` (2)

New ExtendedKeyUpdate message subtypes are assigned by IANA as described in {{iana-eku-registry}}.

A TLS peer which receives a ExtendedKeyUpdate with an unexpected message subtype MUST
abort the connection with an `"unexpected_message"` alert.

The extended key update process can be initiated by either peer after it has
sent a `Finished` message. Implementations that receive an `ExtendedKeyUpdate`
message prior to the sender having sent `Finished` MUST terminate the connection with
an `"unexpected_message"` alert.

The `KeyShareEntry` carried in a `key_update_request` and in
a `key_update_response` MUST use the group that was negotiated by the client
and server during the initial handshake. An implementation that receives an
algorithm other than previously negotiated MUST terminate the connection
with an `"illegal_parameter"` alert.

{{fig-key-update}} shows the interaction graphically. First, support
for the functionality in this specification is negotiated in the
`ClientHello` and the `EncryptedExtensions` messages. Then, the
`ExtendedKeyUpdate` exchange is sent to update the application traffic
secrets.

The extended key update exchange is performed between the initiator
and the responder; either the TLS client or the TLS server may act
as initiator.

~~~
       Client                                           Server

Key  ^ ClientHello
Exch | + key_share
     | + signature_algorithms
     v + extended_key_update   -------->
                                                  ServerHello  ^ Key
                                                  + key_share  | Exch
                                                               v
                                        {EncryptedExtensions   ^ Server
                                       + extended_key_update}  | Params
                                         {CertificateRequest}  v
                                                {Certificate}  ^
                                          {CertificateVerify}  | Auth
                                                   {Finished}  v
                               <--------
     ^ {Certificate}
Auth | {CertificateVerify}
     v {Finished}              -------->
       [Application Data]N     <------->  [Application Data]N
                                  ...
  [EKU(key_update_request)]N   -------->
                               <--------  [EKU(key_update_response)]N
   [EKU(key_update_finish)]N   -------->
                                  ...
       [Application Data]N+1   <------->  [Application Data]N+1

Legend:

    +   Indicates noteworthy extensions sent in the
    previously noted message.

    -   Indicates optional or situation-dependent
    messages/extensions that are not always sent.

    () Indicates messages protected using keys
    derived from a client_early_traffic_secret.

    {} Indicates messages protected using keys
    derived from a [sender]_handshake_traffic_secret.

    []N Indicates messages protected using keys
    derived from [sender]_application_traffic_secret_N.
~~~
{: #fig-key-update title="Extended Key Update Message Exchange in TLS 1.3."}

The `ExtendedKeyUpdate` wire format is:

~~~
enum {
   key_update_request(0),
   key_update_response(1),
   key_update_finish(2),
   (255)
} ExtendedKeyUpdateType;

struct {
   ExtendedKeyUpdateType eku_type;
   select (eku_type) {
      case key_update_request: {
          KeyShareEntry key_share;
      }
      case key_update_response: {
          KeyShareEntry key_share;
      }
      case key_update_finish: {
          /* empty */
      }
   };
} ExtendedKeyUpdate;
~~~

Fields:

* `eku_type`: the subtype of the `ExtendedKeyUpdate` message.
* `key_share`: key share information. The contents of this field is
determined by the specified group and its corresponding definition
(see {{Section 4.3.8 of TLS}}).

# TLS 1.3 Extended Key Update Procedure {#TLSC}

The following steps are taken by a TLS 1.3 implementation; the steps
executed with DTLS 1.3 differ slightly.

1. The initiator sends `ExtendedKeyUpdate(key_update_request)` carrying a
`KeyShareEntry`. While an extended key update is in progress, the
initiator MUST NOT initiate another key update.

1. Upon receipt, the responder sends its own `KeyShareEntry` in a
`ExtendedKeyUpdate(key_update_response)` message. After receiving an
`ExtendedKeyUpdate(key_update_request)`, the responder MUST NOT send an
`ExtendedKeyUpdate(key_update_request)` until it has received
`ExtendedKeyUpdate(key_update_finish)`. The responder MAY defer sending a response if system load or resource
constraints prevent immediate processing. In such cases, the response MUST
be sent once sufficient resources become available.

1. After the responder sends the `ExtendedKeyUpdate(key_update_response)` it
MUST update its send keys.

1. Upon receipt of an `ExtendedKeyUpdate(key_update_response)` the initiator
derives the new secrets from the exchanged key shares. The initiator then updates
its receive keys and sends an empty ExtendedKeyUpdate(key_update_finish) message to
complete the process. The initiator MUST NOT defer derivation of the secrets and
sending the ExtendedKeyUpdate(key_update_finish) message as it would stall the
communication.

1. After sending `ExtendedKeyUpdate(key_update_finish)`, the initiator MUST update its
send keys.

1. Upon receiving the initiator’s `ExtendedKeyUpdate(key_update_finish)`,
the responder MUST update its receive keys.

Both initiator and responder MUST encrypt their `ExtendedKeyUpdate` messages
using the old keys. The Responder MUST ensure that it has received `ExtendedKeyUpdate(key_update_finish)`,
encrypted with the old key, before accepting any messages encrypted with the new keys.

If TLS peers independently initiate the extended key update and the
requests cross in flight, the `ExtendedKeyUpdate(key_update_request)` with the
lower lexicographic order of the `key_exchange` value in
`KeyShareEntry` MUST be ignored. The comparison is performed bytewise on
the contents of the `key_exchange` field, starting with the first byte and
treating each byte as an unsigned integer. The ignored request MUST NOT be
included in the transcript hash. This prevents each
side from advancing keys by two generations. The endpoint that sent the
ignored request MUST abandon the exchange it initiated and act as the
responder for the peer's request, continuing with Step 2. It MUST discard
the ephemeral key exchange material generated for the abandoned request
and MUST generate a fresh key share for its
`ExtendedKeyUpdate(key_update_response)`. The other
endpoint remains the initiator and does not send a response to the ignored
request. If the tie-break comparison yields
equality (an event that should be impossible for genuine
asymmetric key pairs), the endpoint MUST treat this as a protocol violation,
send an "unexpected_message" alert, and close the connection.

The handshake framing uses a single `HandshakeType` for this message
(see {{fig-handshake}}).

~~~
      struct {
          HandshakeType msg_type;    /* handshake type */
          uint24 length;             /* bytes in message */
          select (Handshake.msg_type) {
              case client_hello:          ClientHello;
              case server_hello:          ServerHello;
              case end_of_early_data:     EndOfEarlyData;
              case encrypted_extensions:  EncryptedExtensions;
              case certificate_request:   CertificateRequest;
              case certificate:           Certificate;
              case certificate_verify:    CertificateVerify;
              case finished:              Finished;
              case new_session_ticket:    NewSessionTicket;
              case key_update:            KeyUpdate;
              case extended_key_update:   ExtendedKeyUpdate;
          };
      } Handshake;
~~~
{: #fig-handshake title="TLS 1.3 Handshake Structure."}

## TLS 1.3 Extended Key Update Example

{{fig-key-update}} shows the high-level interaction between a TLS 1.3 client
and server, while {{fig-key-update2}} illustrates an example message exchange
including the updated keys. Similar to the `key_update message`, the
`extended_key_update` message can be sent by either peer after sending its
Finished message.

~~~
       Client                                           Server

Key  ^ ClientHello
Exch | + key_share
     | + signature_algorithms
     v + extended_key_update
                             -------->
                                                  ServerHello  ^ Key
                                                  + key_share  | Exch
                                                               v
                                        {EncryptedExtensions   ^ Server
                                       + extended_key_update}  | Params
                                         {CertificateRequest}  v
                                                {Certificate}  ^
                                          {CertificateVerify}  | Auth
                                                   {Finished}  v
                               <--------
     ^ {Certificate}
Auth | {CertificateVerify}
     v {Finished}              -------->
                                  ...
                              some time later
                                  ...
 [EKU(key_update_request       -------->
       (with key_share))]
                               <-------- [EKU(key_update_response
                                           (with key_share))]
                                        # Server derives new secrets
                                        # and updates SEND keys here
# Client derives new secrets
# and updates RECEIVE keys here
     [EKU(key_update_finish)]  -------->
# Client updates SEND keys here
                                    # Server updates RECEIVE keys here
~~~
{: #fig-key-update2 title="Extended Key Update Example."}

#  DTLS 1.3 Extended Key Update Procedure {#DTLSC}

Unlike TLS 1.3, DTLS 1.3 implementations must take into account that handshake
messages are not transmitted over a reliable transport protocol. The responder
updates its send keys only after receiving `ExtendedKeyUpdate(key_update_finish)`,
which confirms that the initiator has derived the new keys. The initiator updates
its send keys and sending epoch only after it has received a record protected
under the responder's new sending epoch. Because the responder sends such
records only after receiving `ExtendedKeyUpdate(key_update_finish)`, any
record that the initiator successfully deprotects with its new receive keys
confirms that the finish message was received. The explicit ACK of the finish
message is the usual such record, but any other record under the new epoch
serves the same purpose. A record sent by the initiator under the new keys in
turn confirms to the responder that the initiator has completed the update,
allowing the responder to stop retaining the old receive keys for EKU
retransmissions.

EKU messages MUST be transmitted reliably, like other DTLS handshake messages.
If necessary, EKU messages MAY be fragmented as described in {{Section 5.5 of DTLS}}.
Due to the possibility of EKU messages or their acknowledgments being lost,
receivers MUST retain the pre-update keying material until receipt
and successful decryption of a message using the new keys.

Due to packet loss and/or reordering, DTLS 1.3 peers MAY receive records from an
earlier epoch. If the necessary keys are available, implementations SHOULD attempt
to process such records; however, they MAY choose to discard them.

The exchange has the following steps:

1. The initiator sends an `ExtendedKeyUpdate(key_update_request)` message, which contains a
   key share. While an extended key update is in progress, the initiator MUST NOT
   initiate further key updates. This message is subject to DTLS handshake
   retransmission, but delivery is only confirmed when the initiator either receives the
   corresponding `ExtendedKeyUpdate(key_update_response)` or an ACK.

1. Upon receipt, the responder sends its own `KeyShareEntry` in a
   `ExtendedKeyUpdate(key_update_response)` message. After receiving an
   `ExtendedKeyUpdate(key_update_request)`, the responder MUST NOT send an
   `ExtendedKeyUpdate(key_update_request)` until it has received
   `ExtendedKeyUpdate(key_update_finish)`. The responder MAY defer
   sending a response if system load or resource constraints prevent immediate processing.
   In such cases, the responder MUST acknowledge receipt of the key_update_request with an ACK and, once
   sufficient resources become available and the ordering requirements below
   are satisfied, send the key_update_response and
   retransmit it until acknowledged by the initiator. The responder MUST also
   defer the response while earlier independent handshake transmissions remain
   unacknowledged, as specified in {{dtls-handshake-ordering}}, and MUST
   acknowledge the request while waiting. A late ACK for the request does not
   change the EKU state after the corresponding response has been processed.
   Other records covered by that ACK MUST still be handled according to the
   DTLS acknowledgment procedures.

1. On receipt of `ExtendedKeyUpdate(key_update_response)` the initiator derives a secret key based on the
   exchanged key shares. This message also serves as an implicit acknowledgment of the
   initiator's `ExtendedKeyUpdate(key_update_request)`, so no separate ACK is required. The initiator MUST
   update its receive keys and epoch value. The initiator MUST NOT defer derivation of the secrets.

1. The initiator transmits an `ExtendedKeyUpdate(key_update_finish)` message
   using its pre-update send keys and epoch. This message is subject to DTLS
   retransmission until acknowledged. All retransmissions MUST use the same
   epoch and keying material as the original transmission, as specified in
   {{Section 4.2.1 of DTLS}}.

1. Upon receiving the initiator's `ExtendedKeyUpdate(key_update_finish)`,
   the responder MUST update its send and receive keys and their epoch values.
   This message implicitly acknowledges the corresponding
   `ExtendedKeyUpdate(key_update_response)`.

1. The responder MUST acknowledge the received message by sending an ACK
   protected with its updated send keys and epoch, as required by
   {{Section 7 of DTLS}}. While retaining the pre-update receive keys, the
   responder MUST process and acknowledge retransmissions of
   `ExtendedKeyUpdate(key_update_finish)`. These ACKs are also protected with
   the updated send keys and epoch, although the retransmissions themselves
   arrive under the pre-update epoch. The responder MAY send other
   records under its new sending epoch, including application data and, subject
   to {{dtls-handshake-ordering}}, new handshake messages, without waiting for
   a record from the initiator under the new epoch.

1. On receipt of any record that it successfully deprotects with the new
   receive keys, the initiator MUST treat `ExtendedKeyUpdate(key_update_finish)`
   as acknowledged, update its send keys and sending epoch, and stop
   retransmitting `ExtendedKeyUpdate(key_update_finish)`. The EKU exchange is
   then locally complete. This record is typically the ACK sent in Step 6, but
   an ACK record, a handshake message, or application data protected under the
   new epoch all have this effect, because the responder sends under the new
   epoch only after receiving the finish message. This implicit acknowledgment
   is specific to this exchange and supplements the acknowledgment rules of
   {{Section 7 of DTLS}}; it does not relieve the responder of sending the ACK
   required by Step 6. A record that cannot be deprotected MUST NOT have this
   effect. After updating its sending epoch, the initiator processes the record
   according to its content type; a handshake message is acknowledged,
   explicitly or implicitly, under the new sending epoch as specified in
   {{Sections 7 and 7.1 of DTLS}}. Until such a record is received, the
   initiator MUST NOT send any records using the new keys or sending epoch,
   including ACK records, and MUST continue the DTLS retransmission procedure
   for `ExtendedKeyUpdate(key_update_finish)`.

The ordering and acknowledgment requirements in {{dtls-handshake-ordering}}
and {{dtls-transition-acks}} apply throughout this exchange.

## Handshake Ordering Across an EKU {#dtls-handshake-ordering}

Before sending `ExtendedKeyUpdate(key_update_request)`, the initiator MUST
wait until its earlier independent handshake transmissions have been
acknowledged, explicitly or by the response defined for their respective
exchange. The responder MUST satisfy the same requirement before sending
`ExtendedKeyUpdate(key_update_response)`. If this delays the response, the
responder acknowledges the request as specified in Step 2 of {{DTLSC}}.
This requirement concerns acknowledgment of transmitted handshake messages,
not completion of every operation they might request. In particular, an
acknowledged `RequestConnectionId` need not already have been fulfilled by
the delivery of new CIDs.

A responder waiting for those earlier acknowledgments MUST also defer
new independent handshake transmissions, subject to the PHA exception
below. It continues retransmitting already outstanding messages.

From sending its request until completing Step 7, the initiator MUST defer
new independent handshake transmissions. From sending its response until
receiving `ExtendedKeyUpdate(key_update_finish)` and updating its sending
epoch, the responder MUST do likewise. The exception for completing a PHA
exchange whose request crosses an EKU request is specified in
{{pha-eku-ordering}}. Any handshake transmissions made for that exception
MUST be acknowledged before the initiator sends EKU finish or the responder
sends EKU response, respectively. Processing a crossed EKU request follows
the EKU collision rules and is not blocked by this deferral of new
independent handshake transmissions. The acknowledgment requirement at the
beginning of this section still applies. If an endpoint abandons its own
request and becomes the responder, the abandoned request remains an earlier
outstanding handshake transmission. The endpoint MUST NOT send
`ExtendedKeyUpdate(key_update_response)` until that request has been
acknowledged. While waiting, it MUST acknowledge the peer's request as
specified in Step 2 of {{DTLSC}}.

`ExtendedKeyUpdate(key_update_finish)` is the initiator's last new
handshake message in its pre-update sending epoch.
`ExtendedKeyUpdate(key_update_response)` is the responder's last new
handshake message in its pre-update sending epoch. An endpoint that receives
a new handshake message in that epoch with a `message_seq` greater than
the corresponding closing message MUST terminate the connection with an
`unexpected_message` alert. Retransmissions and reordered earlier messages
are distinguished using the DTLS handshake sequencing procedures and MUST
NOT be treated as violations of this rule merely because they arrive later.
EKU does not reset the handshake `message_seq` counter.

These restrictions do not prohibit retransmissions, ACK records, or
application data. Retransmissions MUST use the original epoch and keying
material. An endpoint MUST continue processing ACKs and retransmissions
needed to complete outstanding transmissions while waiting to send an EKU
message. Explicit ACKs acknowledge only the records they identify. An ACK
received under the pre-update epoch does not complete EKU, regardless of
which records it covers. Completion of the exchange at the initiator follows
from the epoch of the received record, as specified in Step 7.

## Records Received During the Epoch Transition {#dtls-transition-acks}

Between Step 3 and Step 7, the initiator holds the new receive keys but
still sends under its pre-update epoch. Any record from the responder that
the initiator successfully deprotects with the new receive keys completes
the exchange as specified in Step 7 before the record itself is processed.
Consequently, no record received under the new epoch needs to be buffered
or left unacknowledged on account of the EKU exchange. Handshake messages
received under the new epoch are processed and acknowledged according to
{{Sections 7 and 7.1 of DTLS}}, with the ACK protected under the new sending
epoch. Application data received under the new epoch is delivered as usual.
Reception of a record under the new epoch while the exchange is in progress
MUST NOT be treated as an `unexpected_message` error; other message validity
and ordering requirements remain in effect.

ACKs for EKU messages are sent after the handshake and are therefore
protected, because {{Section 7 of DTLS}} requires the highest available
sending epoch. An ACK record received in epoch 0 MUST NOT be treated as
acknowledging an EKU message and MUST be silently discarded.

Records protected under the pre-update epoch can still arrive after the
initiator has completed the exchange, for example a reordered record that
the responder sent before processing `ExtendedKeyUpdate(key_update_finish)`.
Such records are handled as described at the beginning of {{DTLSC}}.

Connection-ID processing is independent of the traffic-key transition.
When a `NewConnectionId` with `cid_immediate` is processed, the new CID
MUST be used as required by {{Section 9 of DTLS}}, including for subsequent
EKU retransmissions that still use the old epoch and keys. Such records
are newly protected with the appropriate header and record number. A
`NewConnectionId` received under the pre-update epoch does not indicate
that `ExtendedKeyUpdate(key_update_finish)` was received; only a record
protected under the new epoch does, as specified in Step 7. CID lookup
and retention of the old receive keys MUST allow the required EKU
retransmissions to reach the appropriate connection state.

The initiator MUST continue retransmitting `ExtendedKeyUpdate(key_update_finish)`
under the old keys and epoch until Step 7 completes, and the responder MUST
continue processing and acknowledging those retransmissions while retaining
the old receive keys.

If DTLS peers independently initiate the extended key update and the
requests cross in flight, they are resolved as specified in {{TLSC}}.
The ignored request is still a DTLS handshake message. The endpoint that
ignores it MUST reassemble and sequence it as specified in
{{Sections 5.2 and 5.5 of DTLS}} and, because it sends no response, MUST
acknowledge it and any retransmission of it with an ACK as specified in
{{Section 7 of DTLS}}. The endpoint that sent the ignored request MUST
continue the DTLS retransmission procedure for that request until it is
acknowledged, even though it has abandoned the exchange. Otherwise, a lost
request would leave a gap in the handshake message sequence and prevent the
peer from processing subsequent handshake messages. As specified in
{{dtls-handshake-ordering}}, that endpoint sends its
`ExtendedKeyUpdate(key_update_response)` only after the abandoned request
has been acknowledged.

## Handshake Message Format

The handshake framing uses a single `HandshakeType` for this message
(see {{fig-dtls-handshake}}).

~~~
       enum {
           client_hello(1),
           server_hello(2),
           new_session_ticket(4),
           end_of_early_data(5),
           encrypted_extensions(8),
           request_connection_id(9),
           new_connection_id(10),
           certificate(11),
           certificate_request(13),
           certificate_verify(15),
           finished(20),
           key_update(24),
           extended_key_update(TBD),  /* new */
           message_hash(254),
           (255)
       } HandshakeType;

       struct {
           HandshakeType msg_type;    /* handshake type */
           uint24 length;             /* bytes in message */
           uint16 message_seq;        /* DTLS-required field */
           uint24 fragment_offset;    /* DTLS-required field */
           uint24 fragment_length;    /* DTLS-required field */
           select (msg_type) {
               case client_hello:          ClientHello;
               case server_hello:          ServerHello;
               case end_of_early_data:     EndOfEarlyData;
               case encrypted_extensions:  EncryptedExtensions;
               case certificate_request:   CertificateRequest;
               case certificate:           Certificate;
               case certificate_verify:    CertificateVerify;
               case finished:              Finished;
               case new_session_ticket:    NewSessionTicket;
               case key_update:            KeyUpdate;
               case extended_key_update:   ExtendedKeyUpdate;
               case request_connection_id: RequestConnectionId;
               case new_connection_id:     NewConnectionId;
           } body;
       } DTLSHandshake;
~~~
{: #fig-dtls-handshake title="DTLS 1.3 Handshake Structure."}

## DTLS 1.3 Extended Key Update Example

The following example illustrates a successful extended key update,
including how the epochs change during the exchange.

~~~
Client                            Server
(Initiator)                       (Responder)

  /---------------------------------------\
 |           Initial Handshake             |
  \---------------------------------------/

[C: tx=3, rx=3]                   [S: tx=3, rx=3]
[Application Data]               -------->
[C: tx=3, rx=3]                   [S: tx=3, rx=3]

[C: tx=3, rx=3]                   [S: tx=3, rx=3]
                                  <--------   [Application Data]
[C: tx=3, rx=3]                   [S: tx=3, rx=3]

  /---------------------------------------\
 |           Some time later ...           |
  \---------------------------------------/

[C: tx=3, rx=3]                   [S: tx=3, rx=3]
[EKU(key_update_request)]  -------->
                                  # no epoch change yet

                           <-------- [EKU(key_update_response)]
# Sent under OLD epoch. Server does NOT bump yet.

# Step 3: initiator bumps RECEIVE epoch on
# receiving key update response-in:
# (rx:=rx+1; tx still old)
[C: tx=3, rx=4]                   [S: tx=3, rx=3]

[EKU(key_update_finish)]   -------->
# Sender's Fin is tagged with OLD tx (3).
# Initiator retains OLD tx until it receives a
# record under the NEW epoch.
[C: tx=3, rx=4]                   [S: tx=3, rx=3]

# Step 5: responder bumps BOTH tx and rx on Fin-in:
[C: tx=3, rx=4]                   [S: tx=4, rx=4]

                           <-------- [ACK] (tag=new)

# Step 7: first record under the NEW epoch (here the ACK)
# stops Fin retransmission and bumps SEND epoch.
[C: tx=4, rx=4]                   [S: tx=4, rx=4]

[Application Data]         -------->
[C: tx=4, rx=4]                   [S: tx=4, rx=4]

                           <--------   [Application Data]
[C: tx=4, rx=4]                   [S: tx=4, rx=4]
~~~
{: #dtls-key-update title="Example DTLS 1.3 Extended Key Update: Message Exchange."}

{{dtls-table}} shows the steps, the message in flight, and the epoch changes on both sides.
The A/B -> X/Y notation indicates the change of epoch values for tx/rx before and after
the message transmission.

~~~
+--------------------+----------------+--------------+
| Message            | Client tx/rx   | Server tx/rx |
+--------------------+----------------+--------------+
| APP ------------>  | 3/3 -> 3/3     | 3/3 -> 3/3   |
| <------------ APP  | 3/3 -> 3/3     | 3/3 -> 3/3   |
| req -------------> | 3/3 -> 3/3     | 3/3 -> 3/3   |
| <------------ resp | 3/3 -> 3/4     | 3/3 -> 3/3   | <- step 3
| Fin  ------------> | 3/4 -> 3/4     | 3/3 -> 4/4   | <- step 5
| <------------- ACK | 3/4 -> 4/4     | 4/4 -> 4/4   | <- step 7
| APP -------------> | 4/4 -> 4/4     | 4/4 -> 4/4   |
| <------------- APP | 4/4 -> 4/4     | 4/4 -> 4/4   |
+--------------------+----------------+--------------+
~~~
{: #dtls-table title="Example DTLS 1.3 Extended Key Update: Epoch Changes."}

{{dtls-implicit-ack}} shows the exchange when the ACK of
`ExtendedKeyUpdate(key_update_finish)` is lost. The responder has already
updated its epochs and continues sending. The first record that the
initiator deprotects under the new epoch, here application data, completes
the exchange and ends the retransmission of the finish message. The
responder can stop retaining the old receive keys once the first record
from the initiator arrives under the new epoch.

~~~
Client                            Server
(Initiator)                       (Responder)

[C: tx=3, rx=4]                   [S: tx=3, rx=3]
[EKU(key_update_finish)]   -------->   (epoch 3)
# Step 5: responder bumps BOTH tx and rx on Fin-in:
[C: tx=3, rx=4]                   [S: tx=4, rx=4]

                      X    <-------- [ACK] (epoch 4, lost)

                           <-------- [Application Data] (epoch 4)
# Step 7: record deprotected with the NEW receive keys.
# Fin is treated as acknowledged; tx := 4;
# Fin retransmission stops.
[C: tx=4, rx=4]                   [S: tx=4, rx=4]

[Application Data]         -------->   (epoch 4)
# Responder can stop retaining the epoch-3 receive keys.
[C: tx=4, rx=4]                   [S: tx=4, rx=4]
~~~
{: #dtls-implicit-ack title="Example DTLS 1.3 Extended Key Update: Lost ACK."}


# Updating Traffic Keys {#key_update}

When the extended key update message exchange is completed both peers
have successfully updated their application traffic keys. The
key derivation function described in this document is used to perform
this update.

The design of the key derivation function for computing the next
generation of application_traffic_secret is motivated by the desire
to include

* a secret derived from the negotiated key exchange, whether (EC)DHE, post-quantum KEM, or a PQ/T hybrid mechanism,
* a secret that allows the new key exchange to be cryptographically
bound to the previously established secret,
* a transcript hash that is updated after each Extended Key Update exchange by
hashing the previous transcript hash together with the current
ExtendedKeyUpdate(key_update_request) and
ExtendedKeyUpdate(key_update_response) messages. This binds any
encapsulation ciphertext and public key used in PQ/T hybrid or post-quantum key exchanges
to the input keying material (IKM) and cryptographically binds the newly derived secrets to the
original handshake transcript, all prior EKU exchanges, the current EKU
exchange, and the corresponding KEM public key and encapsulation ciphertext, and
* new label strings to distinguish it from the key derivation used in
TLS 1.3.

The transcript_hash_N denotes the transcript hash value associated with
generation N. transcript_hash_0 is Transcript-Hash(ClientHello..client
Finished) of the initial handshake. During each Extended Key Update
exchange, transcript_hash_N+1 is computed over the concatenation of
transcript_hash_N, the `ExtendedKeyUpdate(key_update_request)` handshake
message, and the `ExtendedKeyUpdate(key_update_response)` handshake message,
with handshake messages encoded as specified in {{Section 4.1 of TLS}}
for TLS and {{Section 5.2 of DTLS}} for DTLS:

~~~

 transcript_hash_N+1 = Transcript-Hash(transcript_hash_N ||
                                       EKU(key_update_request) ||
                                       EKU(key_update_response))
~~~

Once transcript_hash_N+1 has been computed, transcript_hash_N can be deleted.
No prior transcript hash values need to be retained for future EKU exchanges.

`main_secret_N` denotes the Main Secret (see {{Section 7.1 of TLS}})
associated with generation N.

{{key-hierarchy}} shows the key derivation hierarchy.

~~~
       main_secret_N
             |
             v
       Derive-Secret(., "derived", "")
             |
Shared       v
Secret -> HKDF-Extract = main_secret_N+1
             |
             +-----> Derive-Secret(., "c ap traffic",
             |                     transcript_hash_N+1)
             |                = client_application_traffic_secret_N+1
             |
             +-----> Derive-Secret(., "s ap traffic",
             |                     transcript_hash_N+1)
             |                = server_application_traffic_secret_N+1
             |
             +-----> Derive-Secret(., "exp master",
             |                     transcript_hash_N+1)
             |                = exporter_secret_N+1
~~~
{: #key-hierarchy title="Key Derivation Hierarchy."}

During the initial handshake, the Main Secret is generated (see
{{Section 7.1 of TLS}}). Since the main_secret
is discarded during the key derivation procedure, a derived value is
stored. This stored value then serves as the input salt to the first
key update procedure that incorporates the shared secret as
IKM to produce main_secret_N+1. The derived value
from this new main secret serves as input salt to the subsequent key
update procedure, which also incorporates a fresh shared secret as
IKM. This process is repeated for each additional key update procedure.

The shared secret is determined by the negotiated key exchange mechanism.
In the base protocol, this mechanism is (EC)DHE (see {{Section 7.4 of
TLS}}). Post-quantum and hybrid key exchange mechanisms derive the
shared secret as specified by their respective definitions. See also
{{pqc-cons}}.

The traffic keys are re-derived from
client_application_traffic_secret_N+1 and
server_application_traffic_secret_N+1, as described in
{{Section 7.3 of TLS}}.

Once client_/server_application_traffic_secret_N+1 and its associated
traffic keys have been computed, implementations SHOULD delete
client_/server_application_traffic_secret_N and its associated
traffic keys as soon as possible. Note: The
client_/server_application_traffic_secret_N and its associated
traffic keys can only be deleted by the responder after receiving the
`ExtendedKeyUpdate(key_update_finish)` message.

Once client_/server_application_traffic_secret_N+1 and the corresponding traffic
keys are in use, all subsequent records, including alerts and post-handshake
messages MUST be protected using those keys.

# Resumption {#resumption}

EKU provides post-compromise recovery for the TLS connection in which it is performed.
The recovery guarantees depend on the threat model in {{threat-model}}. In typical deployment
environments, PSKs established via the NewSessionTicket mechanism are generated and
reside in endpoint memory. Although such PSKs may subsequently
be stored in secure storage, they are exposed during this initial processing window,
and compromise of endpoint memory during this period is sufficient to reveal them.
Consequently, later protection using secure storage does not prevent their prior
compromise. These PSKs are sufficient to establish new authenticated TLS connections.
Even if an implementation invalidates previously issued PSKs upon completion of the
EKU exchange, an attacker that has already obtained such a PSK may initiate and
complete a resumed session prior to that invalidation. In such environments, EKU does
not prevent the use of previously issued PSKs.

Accordingly, endpoints that enable EKU MUST disable resumption using PSKs established
via the NewSessionTicket mechanism. `resumption_main_secret_N+1` is not
derived for this reason in {{key-hierarchy}}.

When this extension has been successfully negotiated, the server MUST NOT
send `NewSessionTicket` messages on the connection. The client MUST silently
ignore otherwise valid `NewSessionTicket` messages received on that connection
and MUST NOT retain or use the tickets for session resumption. Receipt of
such a message MUST NOT, by itself, cause the client to terminate the
connection. Other applicable requirements for message validity and ordering
remain in effect.

For DTLS, only the content of the `NewSessionTicket` is ignored> the client MUST still reassemble, sequence, and acknowledge the message as specified in {{Sections 5.2, 5.5 and 7 of DTLS}}, so that processing of subsequent handshake messages is not blocked. A ticket received under the new epoch while an EKU exchange is in progress is handled like any other handshake message, as specified in {{dtls-transition-acks}}.

# Post-Quantum Cryptography Considerations {#pqc-cons}

The shared secret used by the Extended Key Update mechanism is derived according
to the negotiated key exchange method. As a result, this specification supports
the same classes of key establishment mechanisms as TLS itself, including traditional
Diffie-Hellman-based key exchanges, post-quantum key encapsulation mechanisms (KEMs),
and hybrid combinations thereof.

In the base TLS protocol, the shared secret is typically established using (EC)DHE
(see {{Section 7.4 of TLS}}). Recent extensions have introduced support for post-quantum
and hybrid key establishment mechanisms to facilitate the transition to post-quantum
cryptography. The rationale for this transition and the associated terminology are
discussed in {{RFC9958}} and {{RFC9794}}, respectively.

For hybrid mechanisms such as SecP256r1MLKEM768, defined in {{I-D.ietf-tls-ecdhe-mlkem}},
the shared secret is derived by combining the outputs of the constituent algorithms;
specifically, it is the concatenation of the ECDHE and ML-KEM shared secrets. For
ML-KEM-only key exchange, as defined in {{I-D.ietf-tls-mlkem}}, the ML-KEM shared
secret is provided directly to the TLS key schedule in place of the (EC)DHE shared
secret.

The Extended Key Update protocol reuses the key exchange representation defined by the
negotiated mechanism. Consequently, the exchange of fresh key shares during an Extended
Key Update follows the same encoding and shared-secret derivation rules as the
corresponding TLS handshake. For KEMs, the initiator generates the encapsulation key
and the responder performs encapsulation against it, regardless of which peer acted
as the TLS client or server during the initial handshake.

# SSLKEYLOGFILE Update

As a successful extended key update exchange invalidates previous secrets,
SSLKEYLOGFILE {{?TLS-KEYLOGFILE=I-D.ietf-tls-keylogfile}} needs to be populated with new
entries. As a result, four additional secret labels are utilized in the
SSLKEYLOGFILE:

1. `CLIENT_TRAFFIC_SECRET_N+1`: identifies the
client_application_traffic_secret_N+1 in the key schedule

1. `SERVER_TRAFFIC_SECRET_N+1`: identifies the
server_application_traffic_secret_N+1 in the key schedule

1. `EXPORTER_SECRET_N+1`: identifies the
exporter_secret_N+1 in the key schedule

1. `EXPORTER_SECRET_0`: identifies exporter_secret_0, the initial secret of
the generation-aware exporter interface ({{exporter}})

Similar to other entries in the SSLKEYLOGFILE, the label is followed by the
32-byte value of the Random field from the ClientHello message that
established the TLS connection, and the corresponding secret encoded in
hexadecimal.

SSLKEYLOGFILE entries for the extended key update MUST NOT be produced if
SSLKEYLOGFILE was not used for other secrets in the handshake.

Note that each successful Extended Key Update invalidates all previous
SSLKEYLOGFILE secrets including past iterations of `CLIENT_TRAFFIC_SECRET_`,
`SERVER_TRAFFIC_SECRET_` and `EXPORTER_SECRET_`.

# Exporter {#exporter}

## Post-Compromise Security for the Initial Exporter Secret

The TLS 1.3 Key Schedule, see Figure 5 of {{TLS}}, derives the exporter_secret from the main secret. This
exporter_secret is static for the lifetime of the connection and is not updated by a standard key update.

A core design goal of this specification is not met if the exporter_secret does not change.
Therefore, this document defines an exporter interface that derives a fresh exporter secret
whenever new application traffic keys are updated through the EKU. Prior to the first
Extended Key Update, this interface uses an initial exporter secret, denoted
exporter_secret_0.

If exporter_secret_0 were identical to exporter_secret, which is retained
for the lifetime of the connection, a later compromise of exporter_secret
would reveal all keying material exported under exporter_secret_0, even
after exporter_secret_0 is discarded.

Therefore, exporter_secret_0 MUST be distinct from the exporter_secret. This separation
ensures that compromise of the TLS exporter interface does not compromise outputs
derived from the exporter interface defined in this document.

exporter_secret_0 is derived from the Main Secret and the handshake transcript. It uses
the label "exporter eku" rather than "exp master", because "exp master" with the Main
Secret yields the TLS exporter_secret. exporter_secret_N+1 uses "exp master" with
main_secret_N+1 (see {{key-hierarchy}}). exporter_secret_0 is computed as follows:

~~~~
exporter_secret_0 =
Derive-Secret(Main Secret,
"exporter eku",
Transcript-Hash(ClientHello..server Finished))
~~~~

Applications that require post-compromise security MUST use the exporter
interface defined in this document. This exporter interface is independent of
the TLS exporter defined in {{Section 7.5 of TLS}}, which continues to use a
static `exporter_secret` for the lifetime of the connection for compatibility with "legacy" applications.

## Exporter Usage After Extended Key Update

Protocols such as DTLS-SRTP and DTLS-over-SCTP rely on TLS or DTLS for
key establishment, but reuse portions of the derived keying material for
their own specific purposes. These protocols use the TLS exporter defined
in {{Section 7.5 of TLS}}. Exporters are also used for deriving
authentication related values such as nonces, as described in {{!RFC9729}}.

Once the Extended Key Update mechanism is complete, such protocols would
need to use the newly derived exporter secret to generate Exported Keying Material
(EKM) to protect packets. The exporter_secret_N+1 derived in
{{key_update}} will be used as the "Secret" in the exporter function, defined in
{{Section 7.5 of TLS}}, to generate EKM, ensuring that the exported keying material
is aligned with the updated security context. Compromise of a previous exporter secret does not suffice to derive
exporter_secret_N+1.

When a new exporter secret becomes active following a successful Extended
Key Update, the TLS or DTLS implementation would have to provide an
asynchronous notification to the application indicating that:

* A new generation has become active, and the (D)TLS implementation
  MUST include the corresponding generation N, where exporter_secret_N
  is the exporter secret of that generation. Generation 0 corresponds
  to exporter_secret_0, and each successful Extended Key Update
  increments N by one, so both peers associate the same generation
  with the same exporter secret. Applications use the generation to
  request keying material through a generation-aware exporter
  interface, so a subsequent Extended Key Update does not change the
  result.

Applications are notified that a new exporter generation is active when
EKU completes locally. This notification reports local availability. It
does not establish that the peer has already completed EKU or that an
earlier application operation has completed.

* In TLS, the initiator triggers notification after Step 5 in {{TLSC}},
  and the responder triggers notification after Step 6 in {{TLSC}}.
* In DTLS, the initiator triggers notification to the application
  after Step 7 in {{DTLSC}}, and the responder triggers notification
  after Step 6 in {{DTLSC}}.

The corresponding EKM is obtained by the application through the generation-aware
exporter interface using the generation and its chosen label and context
values as defined in {{Section 7.5 of TLS}}. The application conveys the
generation it used to the peer, for example with the protected data, so that
the peer derives the same EKM.

The (D)TLS implementation retains the exporter secret of an earlier
generation only for a short period, comparable to the retention of keys for
prior epochs in {{Section 4.2.1 of DTLS}}, so that operations which selected
that generation can complete. A retained secret remains exposed to a later
compromise. A request for a discarded generation MUST fail. Retention of keying material
derived from older generations is application-specific. For example, a
DTLS-SRTP application might retain an older packet-protection context while
its replay window still accepts packets protected with that context, as
described in {{Section 3.3.2 of !RFC3711}}.

Selection, buffering, or expiration of an application operation MUST NOT
prevent an EKU exchange from progressing.


# Interaction with Post-Handshake Operations {#exported}

EKU changes traffic secrets, exporter secrets, and the transcript context
used by subsequent authentication. Operations that depend on that state
need both consistent context selection and suitable ordering across the
change. This section specifies both for Post-Handshake Certificate-Based
Client Authentication (PHA), carried by the handshake protocol, and for
Exported Authenticators, carried by an application protocol. The additional DTLS transmission and acknowledgment
rules are specified in {{dtls-handshake-ordering}} and
{{dtls-transition-acks}}.

EKU provides fresh traffic secrets, but after compromise of the connection state
described in {{threat-model}}, EKU alone does not authenticate the exchange.
An attacker that retains this state, including the value used to derive
main_secret_N+1, can act as a person-in-the-middle during the exchange,
cause the peers to derive divergent traffic secrets, and learn the new keys.
TLS 1.3 provides two mechanisms that can detect such divergence, each with a different scope.
Post-Handshake Certificate-Based Client Authentication ({{Section 4.3.6 of TLS}}) only authenticates the client to the server,
and therefore allows only the server to detect divergence. Exported Authenticators {{!RFC9261}}
authenticate the endpoint that produces the authenticator, so detection at both endpoints
requires an authenticator in each direction.

## Post-Handshake Certificate-Based Client Authentication

When Post-Handshake Certificate-Based Client Authentication ({{Section 4.7.2 of TLS}}) is
performed after an Extended Key Update (EKU) is complete, the Handshake Context used for
the transcript hash is updated. It consists of transcript_hash_N+1 concatenated
with the CertificateRequest message. Both endpoints use the Handshake Context in effect
when the CertificateRequest is sent. The Finished message is computed using a
MAC key derived from the Base Key of the new generation (client_application_traffic_secret_N+1).
Because the CertificateVerify message is signed with the private key corresponding to the
client's end-entity certificate over this Handshake Context, the server can detect divergent
key state. Post-Handshake Certificate-Based Client Authentication does not reauthenticate the server, so the client gains
no equivalent assurance. A client that requires such assurance can request an Exported
Authenticator from the server.

## Exported Authenticators {#eku-ea}

This document extends Section 5.1 of {{!RFC9261}} with a generation-aware
Exported Authenticator interface. For this interface, the Handshake Context
and Finished MAC Key MUST be derived from `exporter_secret_G` for the
explicitly selected exporter generation G. The same generation MUST be
used for creation and validation of an authenticator, even if another EKU
completes between those operations. The derivation labels and authenticator
construction otherwise follow {{RFC9261}}.

Implementations supporting this interface MUST allow the application to
select the generation for both creation and validation. For a requested
authenticator, the requesting application MUST select the generation when
constructing the request, and the responding application MUST use that
generation. For an unsolicited server authenticator, the generating
application selects it. In both cases, the application protocol MUST
unambiguously identify the generation to the verifier and bind it to the
authenticated operation.

The `certificate_request_context` can carry this identification as part of
an application-defined encoding. That encoding MUST preserve the context's
length limits, uniqueness requirements, and request-response association
from {{RFC9261}}. It MUST identify the same exporter generation at both
endpoints, using the generation N defined in {{exporter}}.
This specification does not define a common wire encoding
for application protocols.

If the selected generation is unknown, unavailable, expired, or disallowed
by application policy, creation or validation MUST fail explicitly rather
than use the current exporter or retry with a different generation. An
application MUST NOT select a generation before the (D)TLS implementation
has reported it as active, as described in {{exporter}}. Each endpoint
reports a generation only once its part of the EKU exchange is complete.
In TLS, the peer has therefore already derived that generation when an
authenticator or request selecting it arrives. In DTLS, a record carrying
such a request or authenticator is protected under the new epoch and
completes the peer's exchange on receipt, as specified in Step 7 of
{{DTLSC}}. No deferral of the operation is therefore required.
These failures are application-operation failures and do not, by
themselves, require termination of the (D)TLS connection.

An application checking for key divergence after an EKU MUST select the
generation resulting from that EKU. If interference has caused the peers
to derive different exporter secrets for that generation, the authenticator
cannot be successfully validated as specified in {{Section 5.2.4 of RFC9261}}.
Accepting an older-generation authenticator would not establish agreement
on the newly derived secrets.

The existing interfaces in {{RFC9261}} retain their use of the static TLS
exporter defined in {{Section 7.5 of TLS}}. They MUST NOT silently switch to
the generation-aware interface. As discussed in {{Section 7 of RFC9261}}, the
generation-aware interface can also be implemented at the application layer
using the corresponding exporter interface.

Authenticator requests and authenticators are carried by an application
protocol, not as TLS or DTLS handshake messages. Carrying them in DTLS
application data does not create a DTLS handshake acknowledgment obligation.
Application-level delivery and acknowledgment requirements are defined by
the application protocol. The record epoch carrying an authenticator MUST
NOT, by itself, determine the exporter generation used to validate it.

## Ordering of Authentication and Extended Key Update {#pha-eku-ordering}


EKU and Post-Handshake Authentication may both occur during the lifetime
of a (D)TLS connection.  Post-Handshake Certificate-Based Client
Authentication (PHA) is bound to the handshake transcript and computes
its `Finished` message as specified in {{Section 4.5.3 of TLS}}, using a key
derived from the application traffic secret that is active at the time
the `CertificateRequest` is sent. Therefore, specific ordering constraints
are required to preserve cryptographic consistency.

### Post-Handshake Certificate-Based Client Authentication

An endpoint MUST NOT complete an EKU exchange in a manner that transitions
to new application traffic secrets while a PHA exchange is outstanding.

The following constraints apply to both TLS 1.3 and DTLS 1.3:

* An endpoint MUST NOT initiate PHA while an EKU exchange is locally in progress.
  An EKU exchange is locally in progress from the time the endpoint sends or
  receives `ExtendedKeyUpdate(key_update_request)` until it has updated both
  its send keys and its receive keys.

* An endpoint MUST NOT initiate an EKU exchange while a PHA exchange is
  outstanding. A PHA exchange is outstanding at the server from the time it
  sends `CertificateRequest` until it receives the client's `Finished`, and
  at the client from the time it receives `CertificateRequest` until it has
  sent its `Finished`. In DTLS, the client's response additionally has to be
  acknowledged before the client sends an EKU request, as required by
  {{dtls-handshake-ordering}}.

* In a cross-flight condition, if a (D)TLS client sends an EKU request and,
  before receiving a response, receives a `CertificateRequest` from the
  (D)TLS server, the endpoints MUST defer completion of the EKU exchange
  and proceed with the Post-Handshake Authentication exchange. The endpoints
  MUST NOT transition to new application traffic secrets until the
  authentication exchange has completed.

In DTLS, deferred EKU request is acknowledged as specified in {{DTLSC}}.

#### DTLS CertificateRequest Sent After the Server Completes EKU {#dtls-pha-wait-ack}

When the DTLS client initiates EKU, the server completes its part of the
exchange by receiving `ExtendedKeyUpdate(key_update_finish)`, updating its
keys, and sending the ACK. The server can then initiate PHA by sending a
`CertificateRequest` under the new epoch. If the ACK is lost or reordered,
this request can be the first record the client receives under the new
epoch. As specified in Step 7 of {{DTLSC}}, deprotecting it completes the
EKU exchange at the client. The client updates its send keys and sending
epoch, stops retransmitting `ExtendedKeyUpdate(key_update_finish)`, and
then processes the `CertificateRequest` as a request received after EKU
completion. The PHA response records use the new epoch. The PHA Handshake
Context MUST use the transcript updated by this EKU, and the PHA `Finished`
MAC key MUST be derived from the corresponding new
`client_application_traffic_secret_N+1`, as described above. Neither
endpoint may initiate another EKU until this PHA exchange has completed, as
required by the preceding constraints.

The server MUST continue to process and acknowledge retransmissions of
`ExtendedKeyUpdate(key_update_finish)` that were sent before the client
received the `CertificateRequest`, as specified in {{DTLSC}}.

This rule does not change the preceding rule for a `CertificateRequest`
from the pre-update epoch that crosses an EKU request before receipt of the
EKU response.

The following example shows the exchange when the EKU ACK is lost:

~~~
Client (EKU initiator)                  Server (EKU responder)

         <---------------------------- EKU(response) [N]
rx := N+1; tx remains N
EKU(finish) [N] --------------------->
                                       rx := N+1; tx := N+1
         X---------------------------- ACK of EKU(finish) [N+1]
                                       (ACK lost)
         <---------------------------- CertificateRequest [N+1]
Record deprotected under N+1:
EKU(finish) treated as acknowledged
tx := N+1; stop EKU retransmissions
Process CertificateRequest
Certificate [N+1] ------------------->
CertificateVerify* [N+1] ------------>
Finished [N+1] ---------------------->
         <---------------------------- ACK of PHA response [N+1]
~~~
{: #dtls-pha-after-ack title="DTLS PHA Request Completing the EKU Exchange at the Client."}

### Exported Authenticators

No ordering constraints between EKU and Exported Authenticators are needed.
PHA implicitly uses the transcript and traffic secret that are current when
the `CertificateRequest` is sent. An Exported Authenticator created with the
generation-aware interface is instead bound to an explicitly selected exporter
generation, as specified in {{eku-ea}}, so it can be requested, created, and
validated before, during, or after an EKU exchange. Authenticators created
with the existing interfaces of {{RFC9261}} use the static exporter secret
and are not affected by EKU.

# Deployment Considerations {#deployment}

Extended Key Update is enabled by explicit configuration, either by an
operator for all applications on a device or by an application that
needs it. The configuration includes a policy for when to initiate an
Extended Key Update, for example at a fixed interval or after a certain
amount of data has been exchanged. When enabled by an operator, the
application may not be aware of Extended Key Update. Enabling it has
the following effects:

* Resumption using PSKs established via the NewSessionTicket mechanism is
  disabled ({{resumption}}).

* Applications that use exported keying material and require post-compromise
  security use the exporter interface defined in {{exporter}}.

* Post-Handshake Certificate-Based Client Authentication and Exported
  Authenticators performed after an Extended Key Update are bound to the
  updated keys ({{exported}}).

Implementations can warn when the exporter defined in
{{Section 7.5 of TLS}} is used on a connection where Extended Key
Update was negotiated.

#  Security Considerations

This section discusses additional security and operational aspects introduced by the Extended Key Update mechanism. All security considerations of TLS 1.3 {{TLS}} and DTLS 1.3 {{!DTLS=RFC9147}} continue to apply.

## Threat Model {#threat-model}

The specification assumes that the adversary has the following capabilities:

* Network attacker: The adversary has full control over the network
  between the endpoints. It can read, modify, inject, drop, delay, and
  reorder messages, including EKU messages. This is the same
  attacker model assumed by TLS 1.3 (see {{Appendix F of TLS}}).

* Transient endpoint compromise: For a limited period of time, the adversary
  can read the memory of one or both endpoints. During this period it obtains
  all keying material held by that endpoint for the connection, including the
  current application traffic secrets and keys, the exporter secrets, the
  value retained for deriving main_secret_N+1, transcript_hash_N, and any
  ephemeral key exchange material in use. After the compromise ends, the adversary
  retains all keying material obtained but has no access to ephemeral key
  exchange material generated afterwards.

The security guarantees of Extended Key Update depend on the time of compromise
and the adversary's subsequent actions:

1. If compromise ends before an Extended Key Update starts, and the adversary
   does not interfere with the exchange, then the adversary cannot derive the
   traffic keys and exporter secrets established by that Extended Key Update.

2. If the adversary uses keying material obtained during the compromise to act
   as a person-in-the-middle attacker during an Extended Key Update, then security
   cannot be restored. Such interference is detected by the endpoint that
   validates the peer's authentication using a mechanism described in {{exported}}.

The following are out of scope:

* An adversary with ongoing access to keying material on an endpoint,
  also called a persistent adversary.

* Compromise of a long-term private key. An adversary holding it can
  impersonate that endpoint in future TLS connections. The detection guarantees
  in {{exported}} rely on the corresponding private key remaining secure.

If a compromise occurs before the handshake completes, the ephemeral key exchange,
client_handshake_traffic_secret, server_handshake_traffic_secret, and the initial
client_/server_application_traffic_secret could be exposed. Recovery then depends
on the conditions stated above.

## Post-Compromise Security

Under the threat model described in {{threat-model}}, Extended Key Update
provides post-compromise security for long-lived TLS sessions.
To ensure post-compromise security guarantees each update MUST use freshly generated
ephemeral key exchange material. Implementations MUST NOT reuse ephemeral key
exchange material across updates or across TLS sessions.

## Denial-of-Service (DoS)

The Extended Key Update mechanism increases computational and state-management overhead. A malicious peer could attempt to exhaust CPU or memory resources by initiating excessive update requests.

Implementations SHOULD apply the following mitigations:

* Limit the frequency of accepted Extended Key Update requests per session.
* A peer that has sent an Extended Key Update MUST NOT initiate another until the previous update completes.
  If a peer violates this rule, the receiving peer MUST treat it as a protocol violation, send an "unexpected_message" alert, and terminate the connection.

## Operational Guidance

Deployments SHOULD evaluate Extended Key Update performance under load and fault conditions, such as high-frequency or concurrent updates. TLS policies SHOULD define explicit rate limits that balance post-compromise security benefits against potential DoS exposure.

# IANA Considerations

## TLS Flags

IANA is requested to add the following entry to the "TLS Flags"
extension registry {{TLS-Ext-Registry}}:

*  Value: TBD1
*  Flag Name: extended_key_update
*  Messages: CH, EE
*  Recommended: Y
*  Reference: This document

## TLS HandshakeType

IANA is requested to add the following entry to the "TLS HandshakeType"
registry {{TLS-Param-Registry}}:

*  Value: TBD2
*  Description: extended_key_update
*  DTLS-OK: Y
*  Reference: This document

## ExtendedKeyUpdate Message Subtypes Registry {#iana-eku-registry}

IANA is requested to create a new registry "TLS ExtendedKeyUpdate Message Subtypes", within the existing "Transport Layer Security (TLS) Parameters" registry group
{{TLS-Param-Registry}}.
This new registry reserves types used for Extended Key Update entries.
The initial contents of this registry are as follows.

| Value | Description | DTLS-OK | Reference |
| --- | --- | --- | --- |
| 0 | key_update_request | Y | This document |
| 1 | key_update_response | Y | This document |
| 2 | key_update_finish | Y | This document |
| 3-255 | Unassigned | | |

New assignments in the "TLS ExtendedKeyUpdate Message Subtypes" registry will be administered by
IANA through Specification Required procedure {{?RFC8126}}.  The role of the
designated expert is described in {{Section 17 of ?RFC8447}}.  The designated expert
{{RFC8126}} ensures that the specification is publicly available.  It is sufficient to
have an Internet-Draft (that is posted and never published as an RFC) or to cite a
document from another standards body, industry consortium, or any other location.
An expert may provide more in-depth reviews, but their approval should not be taken as an
endorsement of the ExtendedKeyUpdate Message Subtype.

## SSLKEYLOGFILE labels

IANA is requested to add the following entries to the "TLS SSLKEYLOGFILE Labels"
extension registry {{TLS-Ext-Registry}}:

| Value | Description | Reference | Comment |
| --- | --- | --- | --- |
| CLIENT_TRAFFIC_SECRET_N+1 | Secret protecting client records after Extended Key Update | This document | N represents iteration of Extended Key Update |
| SERVER_TRAFFIC_SECRET_N+1 | Secret protecting server records after Extended Key Update | This document | N represents iteration of Extended Key Update |
| EXPORTER_SECRET_N+1 | Exporter secret after Extended Key Update | This document | N represents iteration of Extended Key Update |
| EXPORTER_SECRET_0 | Initial secret of the generation-aware exporter interface | This document | |

--- back

# Acknowledgments

We would like to thank the members of the "TSVWG DTLS for SCTP
Requirements Design Team" for their discussion. The members, in
no particular order, were: Marcelo Ricardo Leitner, Xin Long,
John Mattsson, Claudio Porfiri, Bertrand Rault, K Tirumaleswar Reddy,
Zaheduzzaman Sarker, Hannes Tschofenig, Michael Tüxen, and
Magnus Westerlund.

Additionally, we would like to thank the chairs of the
Transport and Services Working Group (tsvwg) Gorry Fairhurst and
Marten Seemann as well as the responsible area director Martin Duke.

Finally, we would like to thank David Benjamin, Joe Birr-Pixton,
Matthijs van Duin, Scott Fluhrer, Dennis Jackson, Benjamin Kaduk,
Ilari Liusvaara, Eric Rescorla, Rifaat Shekh-Yusef, Martin Thomson,
Mathy Vanhoef, and Thom Wiggers for their review comments and contributions.

We would also like to thank Nik Stuckenbrock, Felix Linker, and Cas Cremers
for the formal analysis of the Extended Key Update mechanism.

# State Machines

The sections below describe the state machines for the extended key update
operation for TLS 1.3 and DTLS 1.3.

The state machine diagrams in the Appendix are provided for illustrative
purposes only to aid understanding of the protocol flow. They are not normative.
In case of any discrepancy between the Appendix diagrams and the protocol
behavior specified in the main body of this document, the text in the
draft takes precedence.

For editorial reasons we abbreviate the protocol message types:

 * Req - ExtendedKeyUpdate(request)
 * Resp - ExtendedKeyUpdate(response)
 * Fin - ExtendedKeyUpdate(key_update_finish)
 * ACK - Acknowledgement message from {{Section 7 of DTLS}}
 * APP - application data payloads

In the (D)TLS 1.3 state machines discussed below, the terms SEND and RECEIVE keys
refer to the send and receive key variables defined in {{term}}.

The TLS state machine diagrams use the following notation:

* Numbered labels (1), (2), … denote normal protocol transitions in the order they occur.
* Lettered labels (A), (B), … denote exceptional or conditional transitions.
* Self-loops indicate that the state does not change as a result of the event.

## TLS 1.3 State Machines

This section describes the initiator and responder state machines.
The diagrams show the EKU message exchange. The ordering rules between EKU
and Post-Handshake Certificate-Based Client Authentication (PHA) in
{{pha-eku-ordering}} apply in addition: PHA is not initiated while an EKU
exchange is in progress, an EKU exchange is not initiated while a PHA
exchange is outstanding, and when a CertificateRequest crosses the client's
Req, completion of the EKU exchange is deferred until the PHA exchange has
completed. Only the last case is shown in the diagrams.

### Initiator State Machine

~~~ aasvg
+----------------------+
| START                |
| send_key=current,    |
| receive_key=current  |
| updating=0           |
+----------------------+
      |
(1) send Req with local KeyShareEntry
    set updating=1
      v
+----------------------+
| WAIT_RESP            |
| updating=1           |
+----------------------+
|  \
|   \ (A) recv peer Req (crossed updates):
|    \  compare peer.key_exchange to local.key_exchange
|     \  - if peer < local: IGNORE peer Req (send nothing)
|      \ - if peer == local: ABORT "unexpected_message"
|       \ - if peer > local: ABANDON local update:
|          * set updating=0
|          * discard the key share of the abandoned Req
|          * act as RESPONDER: send Resp with fresh KeyShareEntry,
|            derive new secrets, then proceed as in responder flow
|
|  (B) recv CertificateRequest (client; crossed with Req):
|      complete the PHA exchange first; no key update
|      until it has completed (remain in WAIT_RESP)
|
|  (2) recv Resp with key_share:
|      derive new secrets
|      update RECEIVE key (receive_key := new)
|      send Fin (encrypted under old keys)
|      update SEND key (send_key := new)
|      set updating=0
       v
+----------------------+
| FINISHED             |
+----------------------+
~~~

Notes:

- Fin message is sent under old keys.
- If a standard KeyUpdate arrives (EKU negotiated), ABORT "unexpected_message".
- Crossed-requests: ignore the request with LOWER lexicographic key_exchange; if equal, abort.
- Crossed PHA (B): a client that receives a CertificateRequest before the Resp completes the PHA exchange under the current keys; the EKU exchange completes afterwards, as specified in {{pha-eku-ordering}}.

### Responder State Machine

~~~ aasvg
+----------------------+
| START                |
| send_key=current,    |
| receive_key=current  |
| updating=0           |
+----------------------+
      |
(1) recv Req
    set updating=1
      v
+----------------------+
| RESPOND              |
+----------------------+
|  send Resp with KeyShareEntry
|  (may defer sending if under load;
|   must send once resources free)
|  Crossed PHA: a server whose CertificateRequest crossed the client's Req
| sends Resp only after it receives the client's PHA Finished, as specified in
| {{pha-eku-ordering}}.
|  derive new secrets
|  update SEND keys (send_key := new)
|  --> WAIT_I_FIN
      v
+----------------------+
| WAIT_I_FIN           |
| updating=1           |
+----------------------+
      |
(2) recv Fin (encrypted under old keys)
    update RECEIVE keys (receive_key := new)
    set updating=0
      v
+----------------------+
| FINISHED             |
+----------------------+
~~~

Notes:

- Responder may defer Resp under load (no status reply), then must send it once resources are free.
- Crossed PHA: a server whose CertificateRequest crossed the client's Req does not transition to new keys until the PHA exchange has completed, as specified in {{pha-eku-ordering}}.
- If a standard KeyUpdate arrives (EKU negotiated), ABORT "unexpected_message".

## DTLS 1.3 State Machines

This section describes the initiator and responder state machines.
The diagrams show the EKU message exchange. Sending actions are additionally
subject to {{dtls-handshake-ordering}}, including waiting for earlier
independent handshake transmissions to be acknowledged and deferring new
independent transmissions. Incoming messages follow
{{dtls-transition-acks}}. Those requirements
apply even where a diagram does not show a separate waiting state.

### Terms and Abbreviations

The following variables and abbreviations are used in the state machine diagrams.

- rx - current, accepted receive epoch.
- tx - current transmit epoch used for tagging outgoing messages.
- E - initial epoch value.
- updating - true while a key-update handshake is in progress.
- old_rx - the previous receive epoch remembered during retention.
- retain_old - when true, the receiver still holds the old receive keys and can process records tagged old_rx in addition to rx.
- tag=... - the TX-epoch value written on an outgoing message.
- e==... - the epoch tag carried on an incoming message (what the peer sent).
- FINISHED / START / WAIT_RESP / WAIT_I_FIN / ACTIVATE RETENTION / RESPOND / WAIT_ACK - diagram states; FINISHED denotes the steady state after success.

Crossed requests. If both peers independently initiate the extended key update and the key_update_request messages cross in flight, compare the KeyShareEntry.key_exchange values bytewise, treating each byte as an unsigned integer. The request with the lower lexicographic value must be ignored. If the values are equal, the endpoint must abort with an "unexpected_message" alert. If the peer's value is higher than the local one, the endpoint abandons its in-flight update and processes the peer's request as responder. In DTLS, the ignored request is still sequenced and acknowledged with an ACK, and its sender continues to retransmit it until it is acknowledged and sends its response only after that acknowledgment, as specified in {{DTLSC}}.

### State Machine (Initiator)

The initiator starts in the START state with matching epochs (rx := E; tx := E).
Once its earlier independent handshake transmissions have been acknowledged,
it sends a Req and enters WAIT_RESP (updating := 1). The Req is
retransmitted until the initiator receives the Resp or an ACK of the Req.
The responder sends such an ACK when it defers its response. The ACK only
ends the retransmission; the initiator remains in WAIT_RESP until the Resp
arrives. New independent
handshake transmissions are deferred until local completion, subject to
the PHA cross-flight exception in {{pha-eku-ordering}}. While waiting, APP
data may be sent at any time (tagged with the current tx) and received
according to the APP acceptance rule below.

Once the responder returns Resp with a tag matching the current rx, the initiator derives new key material. The initiator activates retention mode: the old epoch is remembered, the receive epoch is incremented, and application data can be received under both epochs for a transition period. It then sends Fin still tagged with the old tx and enters WAIT_ACK without changing its transmit epoch.

If a peer key_update_request arrives while in WAIT_RESP (crossed updates), apply the crossed-request rule above. If the peer's key_exchange is higher, abandon the local update (updating := 0) and continue as responder: discard the key share of the abandoned request, send key_update_response with a fresh key share, derive new secrets, then proceed with the responder flow. The abandoned Req is still retransmitted until it is acknowledged, and the key_update_response is sent only after that acknowledgment; the peer's request is acknowledged while waiting. If lower, ignore the peer's request but still sequence it and acknowledge it with an ACK; if equal, abort with "unexpected_message".

Upon receiving any record that it deprotects under the updated receive
epoch, typically the responder's ACK of Fin, the initiator treats Fin as
acknowledged, updates its transmit epoch (tx := rx), stops retransmitting
Fin, and clears the update flag. The record is then processed under the new
epoch. The state machine returns to FINISHED. From this point on the
initiator is no longer required to retain the old receive keys and may
clear retain_old. While it still holds those keys, late records under the
old epoch are handled as described at the beginning of {{DTLSC}}.

A CertificateRequest, a peer key_update_request, a NewSessionTicket, or
application data received under the new epoch in WAIT_ACK therefore
completes the update first and is then processed in FINISHED, as specified
in {{dtls-transition-acks}} and {{dtls-pha-wait-ack}}. Records under the
old epoch, including a CID change, do not change tx.

Throughout the process:

* Duplicate messages are tolerated (for retransmission handling).
* Temporary epoch mismatches are permitted while an update is in progress.
* Application data flows continuously, subject to epoch acceptance rules.

~~~ aasvg
+---------------------------------+
| START                           |
| rx := E; tx := E, updating := 0 |
+---------------------------------+
      |
(1) send Req [tag=tx]
    set updating := 1
      v
+------------------------------+
| WAIT_RESP                    |
+------------------------------+
 ^    ^    ^           ^
 |    |    |           |
 |    |    |           |
 |    |    |           +-- (A) recv peer Req (crossed):
 |    |    |                if peer < local  -> IGNORE, send ACK
 |    |    |                                    (Self-Loop)
 |    |    |                if peer == local -> ABORT  (Error)
 |    |    |                if peer > local  -> ABANDON update;
 |    |    |                                    updating := 0;
 |    |    |                                    ACK peer Req;
 |    |    |                                    retransmit Req
 |    |    |                                    until ACKed; then
 |    |    |                                    act as RESPONDER
 |    |    |
 |    |    +-- APP send (anytime)           (Self-Loop)
 |    |
 |    +-- APP recv: retain_old && e == old_rx   (Self-Loop)
 |
 +-- APP recv: e == rx                           (Self-Loop)

          | Timeout: retransmit Req [tag=tx]
          |   (until Resp or ACK of Req is received)
          | recv ACK of Req: stop retransmitting Req,
          |   remain in WAIT_RESP
          |
          | recv Resp [e == rx]
          | derive secrets
          v
+---------------------+
| ACTIVATE RETENTION  |
| old_rx=rx;          |
| retain_old=1; rx++  |
+---------------------+
          |
(2) send Fin [tag=old tx]
          v
+------------------------------+
| WAIT_ACK (updating = 1)      |
+------------------------------+
      |
      |  APP send allowed (send with old tx)
      |  APP recv: retain_old && e == old_rx  (Self-Loop)
      |  Timeout: retransmit Fin [tag=old tx]
      |
(3) recv any record [e==rx]
    (ACK of Fin, handshake message, or APP)
    Fin acknowledged; tx=rx;
    updating := 0; then process the record
      v
+------------------------------------------+
| FINISHED                                 |
| (retain_old may now be cleared)          |
+------------------------------------------+
~~~

### State Machine (Responder)

The responder starts in the START state with synchronized transmit and receive epochs (rx := E; tx := E) and no update in progress. Application data can be transmitted at any time using the sender's current transmit epoch. A receiver accepts application data if the epoch tag on the DTLS record equals the receiver's current receive epoch. If the receiver has retention active (retain_old == true), it should also process DTLS records whose epoch tag equals the remembered previous epoch, but may discard them, as described at the beginning of {{DTLSC}}. Retransmissions of Fin are not discarded while the old receive keys are retained, as described below.

Upon receiving an `ExtendedKeyUpdate(key_update_request)` (Req), the responder
transitions to RESPOND. It waits for acknowledgment of earlier independent
handshake transmissions before sending `ExtendedKeyUpdate(key_update_response)`
and may also defer the response under load. While deferring, it acknowledges
the request. When sent, the response is tagged with the current tx and is
retransmitted until acknowledged explicitly or implicitly by Fin. It is
the last new handshake message in that sending epoch. New independent
handshake transmissions wait until Fin is received and the sending epoch
is updated, as specified in {{dtls-handshake-ordering}}.

After an `ExtendedKeyUpdate(key_update_finish)` (Fin) is received with the correct epoch, the responder:

1. activates retention (old_rx := rx; retain_old := 1),
1. increments both epochs (rx++, tx++),
1. sends ACK tagged with the new tx (which now equals the new rx),
1. clears updating and enters FINISHED.

In FINISHED, while retaining the old receive keys, the responder accepts
retransmissions of Fin under the old epoch and sends a new ACK under its
current tx. The responder may send APP data and, subject to
{{dtls-handshake-ordering}}, new handshake messages under the new tx
without waiting for a record from the initiator under the new epoch.

The responder retains the old receive keys at least until the first record is received under the new rx; after that it may clear retain_old. This record can be application data, a handshake message such as the client's Certificate in a PHA exchange, or an ACK. APP traffic is otherwise permitted at any time; reordering is tolerated by the acceptance rule.

APP acceptance rule (receiver): accept if e == rx. If retain_old is set, records with e == old_rx should also be processed but may be discarded. Once a record with the new rx has arrived, retain_old may be cleared.

~~~ aasvg
+---------------------------------+
| START                           |
| rx := E; tx := E, updating := 0 |
+---------------------------------+
      |
(1) recv Req [e==rx]
    set updating := 1
      v
+----------------------+
| RESPOND              |
+----------------------+
      |
      | send Resp [tag=tx]
      | (may defer; if deferred, ACK Req and later retransmit Resp
      |  until acknowledged by the initiator)
      v
+---------------+
| WAIT_I_FIN    |
| (updating=1)  |
+-------+-------+
      |
(2) recv Fin [e==rx]      (assert accepted)
      |
+---------------------+
| ACTIVATE RETENTION  |
| old_rx=rx;          |
| retain_old=1;       |
| rx=rx+1; tx=tx+1    |
+----------+----------+
      |
(3) send ACK [tag=tx]
    set updating := 0; assert tx==rx
      v
+------------------------------------------+
| FINISHED                                 |
| (retain_old may be cleared after the     |
|  first record at new rx)                 |
+------------------------------------------+
~~~


# Overview of Security Goals

A complete security analysis of the EKU is outside the scope of this document. This appendix provides an informal description of the primary security goals that EKU is designed to achieve.

## Post-Compromise Security (PCS)

Extended Key Update provides post-compromise security under the conditions
and with the guarantees stated in {{threat-model}}. This property follows
from the use of fresh ephemeral key exchange material during each
Extended Key Update.

## Key Freshness and Cryptographic Independence

Each Extended Key Update derives new traffic keys from ephemeral key exchange material. This ensures strong separation between successive traffic keys:

* Compromise of prior traffic keys does not suffice to derive the new traffic keys established by an Extended Key Update.
* Compromise of one of traffic keys does not allow recovery of any earlier or later traffic keys.
* Application data protected under one of the traffic keys cannot be decrypted using keys from another.

## Elimination of Standard KeyUpdate

Once Extended Key Update has been negotiated for a session, peers rely exclusively on EKU rather than the standard TLS 1.3 KeyUpdate mechanism. Relying solely on Extended Key Update helps maintain PCS properties throughout the lifetime of the TLS session.

## Detecting Divergent Key State

As described in {{exported}}, Post-Handshake Certificate-Based Client
Authentication and Exported Authenticators can be used after an Extended Key Update to
detect that the endpoints derived different keys. Detection relies on the
CertificateVerify message, which is signed with a private key the attacker
does not hold, so validation fails and the interference is revealed.
A Certificate message with an empty certificate list carries no
CertificateVerify and therefore cannot detect interference.

If validation of a Post-Handshake Certificate-Based Client Authentication
CertificateVerify or Finished message fails, the server terminates the connection
with a "decrypt_error" alert (see {{Section 4.5.2 of TLS}} and
{{Section 4.5.3 of TLS}}). The client is not guaranteed to receive this alert,
since a person-in-the-middle attacker can drop it.

For Exported Authenticators, the validation result is returned to the application
(see Section 7.4 of {{!RFC9261}}), which decides how to react. Detection at both
endpoints requires an authenticator from each endpoint, as described in {{exported}}.
