import os
import can
import libusb_package

os.environ["PATH"] = os.path.dirname(libusb_package.get_library_path()) + os.pathsep + os.environ["PATH"]

with can.Bus(interface="gs_usb", channel=0, index=0, bitrate=1_000_000) as bus:
    try:
        for msg in bus:
            print(msg)
    except KeyboardInterrupt:
        pass
