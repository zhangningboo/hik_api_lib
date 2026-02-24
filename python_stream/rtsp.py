import cv2


rtsp_url = 'rtsp://127.0.0.1:554/openUrl/nsignMgDh3NcOY9h9cv2Npe95OuT9dCzKD4d'
cap = cv2.VideoCapture(rtsp_url)

if cap.isOpened():
    print('cap is opened')
    ret, frame = cap.read()
    if ret:
        print('frame is read')
        cv2.imwrite('a4f03879c26e4a54b9877c91de78ce05.jpg', frame)
    else:
        print('frame is not read')
else:
    print('cap is not opened')
cap.release()