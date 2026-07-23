// TDD: DocMDP P=1 refusal tests
// Verifies that signing a certified-no-changes document throws
// CertifiedNoChangesException before writing any bytes.
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pdf_cos/pdf_cos.dart';
import 'package:pdf_document/pdf_document.dart';
import 'package:pdf_test_fixtures/pdf_test_fixtures.dart';
import 'package:test/test.dart';

final signerKey = RsaPrivateKey.fromPem(testSignerKeyPem);
final signerCert = pemBytes(testSignerCertPem);
final signedAt = DateTime.utc(2026, 7, 23, 10, 0, 0);

/// Minimal external signer: RSA PKCS#1 v1.5 / SHA-256.
Future<Uint8List> fakeSigner(Uint8List attrs) async =>
    rsaSign(signerKey, '2.16.840.1.101.3.4.2.1',
        crypto.sha256.convert(attrs).bytes);

/// Produces a document certified at the given [p] level and returns its bytes.
Future<Uint8List> buildCertifiedDoc(int p) async {
  final editor = PdfEditor(PdfDocument.open(buildMultiPagePdf(1)));
  return editor.saveSignedPades(
    privateKey: signerKey,
    certificates: [signerCert],
    signingTime: signedAt,
    certify: true,
    docMdpPermissions: p,
  );
}

void main() {
  // Case 1: P=1 — no changes allowed → must refuse
  test('P=1 certified document: saveSignedExternal throws CertifiedNoChangesException', () async {
    final certifiedBytes = await buildCertifiedDoc(1);
    final editor = PdfEditor(PdfDocument.open(certifiedBytes));
    await expectLater(
      editor.saveSignedExternal(
        signer: fakeSigner,
        certificates: [signerCert],
        signingTime: signedAt,
      ),
      throwsA(isA<CertifiedNoChangesException>()),
    );
  });

  // Case 2: P=2 — form filling allowed → must succeed and produce a valid signature
  test('P=2 certified document: saveSignedExternal succeeds with valid signature', () async {
    final certifiedBytes = await buildCertifiedDoc(2);
    final editor = PdfEditor(PdfDocument.open(certifiedBytes));
    final signed = await editor.saveSignedExternal(
      signer: fakeSigner,
      certificates: [signerCert],
      signingTime: signedAt,
    );
    final signatures = PdfSignature.of(PdfDocument.open(signed));
    final approval = signatures.firstWhere((s) => !s.isDocumentTimeStamp);
    expect(approval.validate().intact, isTrue);
  });

  // Case 3: P=3 — form filling + annotations allowed → must succeed
  test('P=3 certified document: saveSignedExternal succeeds', () async {
    final certifiedBytes = await buildCertifiedDoc(3);
    final editor = PdfEditor(PdfDocument.open(certifiedBytes));
    final signed = await editor.saveSignedExternal(
      signer: fakeSigner,
      certificates: [signerCert],
      signingTime: signedAt,
    );
    final signatures = PdfSignature.of(PdfDocument.open(signed));
    expect(signatures.any((s) => !s.isDocumentTimeStamp), isTrue);
  });

  // Case 4: no /P in TransformParams → defaults to 2, signing must succeed.
  // We mutate the in-memory COS of a P=2 certified document to remove /P,
  // then sign using an editor on that same document object.
  test('certified document without explicit /P: defaults to 2, signing succeeds', () async {
    final certifiedBytes = await buildCertifiedDoc(2);
    final doc = PdfDocument.open(certifiedBytes);

    // Strip /P from the TransformParams of the DocMDP SigRef in memory
    final perms = doc.cos.resolve(doc.catalog['Perms']) as CosDictionary;
    final sig = doc.cos.resolve(perms['DocMDP']) as CosDictionary;
    final refs = doc.cos.resolve(sig['Reference']) as CosArray;
    final sigRef = doc.cos.resolve(refs.items.first) as CosDictionary;
    final params = doc.cos.resolve(sigRef['TransformParams']) as CosDictionary;
    params.entries.remove('P'); // remove /P → detection must default to 2

    // Sign the mutated document — should succeed (not throw)
    final editor = PdfEditor(doc);
    final signed = await editor.saveSignedExternal(
      signer: fakeSigner,
      certificates: [signerCert],
      signingTime: signedAt,
    );
    final signatures = PdfSignature.of(PdfDocument.open(signed));
    expect(signatures.any((s) => !s.isDocumentTimeStamp), isTrue);
  });
}
