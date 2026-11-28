# macOS dashboard weather frames

These are the existing sRGB macOS reference frames also used by the Android dashboard weather regression. The viewport is 320 × 240 points, wind is 15 km/h and AQI is 125. The rain glass rectangle starts at (44, 56), measures 230 × 115 points and has an 18-point corner radius. The second frame is at 2.4 seconds, or 9.36 seconds for lightning. The Linux test calls the production renderer and requires mean absolute RGB error at most 2/255 for each frame, with a minimum difference of 0.015/255 between animation phases.
