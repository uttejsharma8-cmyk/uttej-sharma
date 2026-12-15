import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:chrome_security_guard_android/main.dart';

void main() {
  testWidgets('Chrome Security Guard app loads',
      (WidgetTester tester) async {
    // The home screen reads saved history on start-up, so provide an
    // empty in-memory store for the test.
    SharedPreferences.setMockInitialValues({});

    await tester.pumpWidget(const ChromeSecurityGuard());

    expect(find.text('Chrome Security Guard'), findsOneWidget);
    expect(find.text('Welcome!'), findsOneWidget);
    expect(find.text('Scan a Website'), findsOneWidget);
  });
}