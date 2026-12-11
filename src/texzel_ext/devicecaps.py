import sys; from texzel_proto import devicecaps; sys.modules[__name__] = devicecaps  # the cluster table lives in texzel-proto; this name stays so extension code keeps working
