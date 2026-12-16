// Runs in an external consumer without the wrapper's development dependencies.
import 'dart:convert';
import 'dart:io';

import 'package:krusty_kms/krusty_kms.dart';

void main(List<String> args) {
  final wallets = jsonDecode(File(args.single).readAsStringSync()) as List;
  if (wallets.length != 4) throw StateError('Expected four reference wallets');
  final kms = Kms.instance;
  for (final wallet in wallets) {
    final key = kms.l1PublicKey(wallet['mnemonic'], wallet['passphrase'],
        wallet['tag'], wallet['account_index']);
    final address = kms.l1Address(wallet['tag'], key);
    final hex = address.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    if (hex != wallet['address']) throw StateError('Unexpected L1 address');
  }
}
