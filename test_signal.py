from analyzer.fingerprint import signal_quality


print("Signal -45:", signal_quality(-45))
print("Signal -55:", signal_quality(-55))
print("Signal -65:", signal_quality(-65))
print("Signal -75:", signal_quality(-75))
print("Invalid:", signal_quality("hello"))