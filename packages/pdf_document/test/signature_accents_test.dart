// Test TDD : rendu WinAnsi des accentués dans le cartouche de signature.
//
// RED doit montrer :
//   - LastChar == 126  (avant fix : 255)
//   - widthOf(0xE9) retombe sur le fallback (pas la largeur de 'e')
//   - la forme NFD ne produit pas le bon octet dans le content stream
//
// GREEN après fix :
//   - LastChar == 255
//   - Widths[0xE9 - 32] == Widths[0x65 - 32]
//   - content stream contient b'\xe9' pour é
//   - NFD et NFC produisent le même résultat

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pdf_cos/pdf_cos.dart';
import 'package:pdf_document/pdf_document.dart';
import 'package:pdf_test_fixtures/pdf_test_fixtures.dart';
import 'package:test/test.dart';

// ---------------------------------------------------------------------------
// Signer factice (copié du harnais external_signing_test.dart)
// ---------------------------------------------------------------------------
final _key = RsaPrivateKey.fromPem(testSignerKeyPem);
final _cert = pemBytes(testSignerCertPem);

Future<Uint8List> _signer(Uint8List attrs) async =>
    rsaSign(_key, '2.16.840.1.101.3.4.2.1',
        crypto.sha256.convert(attrs).bytes);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Localise le form XObject d'apparence (/AP /N) du premier widget de la
/// première signature du document.
CosStream _appearanceForm(PdfDocument doc) {
  final sig = PdfSignature.of(doc).single;
  final widget = sig.field.widgets.first;
  final ap = doc.cos.resolve(widget['AP']) as CosDictionary;
  return doc.cos.resolve(ap['N']) as CosStream;
}

/// Dictionnaire de police 'Helv' depuis les Resources du form XObject.
CosDictionary _fontDict(PdfDocument doc, CosStream form) {
  final resources =
      doc.cos.resolve(form.dictionary['Resources']) as CosDictionary;
  final fontRes = doc.cos.resolve(resources['Font']) as CosDictionary;
  // 'Helv' est le resourceName de PdfStandardFont.helvetica
  return doc.cos.resolve(fontRes['Helv']) as CosDictionary;
}

/// Produit un document signé avec appearance et le nom donné.
Future<PdfDocument> _signedDoc(String signerName) async {
  final editor = PdfEditor(PdfDocument.open(buildMultiPagePdf(1)));
  final bytes = await editor.saveSignedExternal(
    signer: _signer,
    certificates: [_cert],
    signerName: signerName,
    signingTime: DateTime.utc(2026, 7, 23),
    appearance: const PdfSignatureAppearance(
      page: 1,
      rect: PdfRect(50, 50, 400, 130),
      signedByLabel: 'Signature numérique de',
    ),
  );
  return PdfDocument.open(bytes);
}

void main() {
  // -------------------------------------------------------------------------
  // Assertion 4 : PdfStandardFont.widthOf — mesure invariant
  // -------------------------------------------------------------------------
  test('widthOf(0xE9) == widthOf(0x65)  [é a la largeur de e]', () {
    const font = PdfStandardFont.helvetica;
    final we = font.widthOf(0x65); // e
    final weAcute = font.widthOf(0xE9); // é
    expect(weAcute, equals(we),
        reason:
            'widthOf(0xE9) doit retourner la largeur de "e" (0x65) = $we, '
            'obtenu $weAcute');
  });

  group('cartouche accentué', () {
    late PdfDocument doc;

    setUpAll(() async {
      doc = await _signedDoc('Bénédicte');
    });

    // -----------------------------------------------------------------------
    // Assertion 2 : dictionnaire de police — LastChar et Widths
    // -----------------------------------------------------------------------
    test('LastChar == 255 (plage WinAnsi complète)', () {
      final form = _appearanceForm(doc);
      final fontDict = _fontDict(doc, form);
      final lastChar = (fontDict['LastChar'] as CosInteger).value;
      expect(lastChar, equals(255),
          reason: 'LastChar doit être 255 ; obtenu $lastChar (= 126 avant fix)');
    });

    test('Widths[0xE9 - 32] == Widths[0x65 - 32]  [é a la largeur de e]', () {
      final form = _appearanceForm(doc);
      final fontDict = _fontDict(doc, form);
      final widths = doc.cos.resolve(fontDict['Widths']) as CosArray;
      final we = (doc.cos.resolve(widths[0x65 - 32]) as CosInteger).value;
      final weAcute = (doc.cos.resolve(widths[0xE9 - 32]) as CosInteger).value;
      expect(weAcute, equals(we),
          reason:
              'Widths[0xE9-32] ($weAcute) doit égaler Widths[0x65-32] ($we)');
    });

    // -----------------------------------------------------------------------
    // Assertion 3 : content stream — octet 0xE9 présent pour é
    // -----------------------------------------------------------------------
    test('content stream contient \\xE9 pour é  (octet WinAnsi)', () {
      final form = _appearanceForm(doc);
      final contentBytes = doc.cos.decodeStreamData(form);
      // Chercher la séquence latin1 "num\xE9rique" dans le content stream
      final content = latin1.decode(contentBytes);
      expect(content, contains('num\xE9rique'),
          reason:
              'Le content stream doit contenir l\'octet 0xE9 pour é '
              '(WinAnsi) ; avant fix, é est absent ou remplacé par espace');
    });

    // -----------------------------------------------------------------------
    // Assertion 5 : normalisation NFD → NFC avant layout
    // -----------------------------------------------------------------------
    test('NFD et NFC produisent le même content stream', () async {
      // NFC  : é = U+00E9 (précomposé)
      const nameNfc = 'Bénédicte'; // source Dart = NFC

      // NFD  : é = e (U+0065) + combining acute (U+0301)
      final nameNfd = 'Bénédicte';

      final docNfc = await _signedDoc(nameNfc);
      final docNfd = await _signedDoc(nameNfd);

      final formNfc = _appearanceForm(docNfc);
      final formNfd = _appearanceForm(docNfd);

      final bytesNfc = doc.cos.decodeStreamData(formNfc);
      final bytesNfd = docNfd.cos.decodeStreamData(formNfd);

      expect(latin1.decode(bytesNfd), equals(latin1.decode(bytesNfc)),
          reason:
              'La forme NFD doit produire le même content stream que NFC '
              'après normalisation normalizeLatin()');
    });
  });
}
