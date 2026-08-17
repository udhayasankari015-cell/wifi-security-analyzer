from analyzer.fingerprint import detect_band


print("2412 MHz:", detect_band(2412))
print("2437 MHz:", detect_band(2437))
print("5180 MHz:", detect_band(5180))
print("5955 MHz:", detect_band(5955))
print("Invalid:", detect_band("hello"))